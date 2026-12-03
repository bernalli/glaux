// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxEncoder, GlauxGen, EPqSig, Rng} from "../lib/GlauxEncoder.sol";
import {BKey, BBirth} from "../base/BirthKit.sol";
import {InitMatrixKit} from "./InitMatrixKit.sol";

/// @notice birth proofs order of the checks: with two defects that fail two different checks of initialize, the error is the
/// one of the check that comes first in §5.8. The matrix selects two defects per pair and also runs each defect
/// alone and one birth with no defect. A zero address also cannot pass curve authentication; the slotHash mismatch
/// fixture isolates check 5 BadConfig for the 5/6 precedence cases. Every rejection checks exact error and rollback
/// with value 0 and with value > 0.
/// @dev Spec §11.1 birth proofs, line 3094 ("con più difetti insieme vale l'errore del primo controllo nell'ordine di
/// §5.8"); §5.8, lines 1409-1425. The checks, numbered as there:
///   1 STATE_SLOT = 0, else BadState (line 1410);
///   2 grammar with exact consumption, else BadEncoding (line 1411);
///   3 salt = 0, epoch rule, non-zero keyIds distinct, else BadConfig (line 1412);
///   4 create2Address(H.c) = address(this), else BadConfig (line 1413);
///   5 per slot, kind 3/4 address non-zero and slotHash(kind, key) = slotHash[j], else BadConfig; after that loop,
///     the same material in two slots, else Duplicate (lines 1414-1418);
///   6 every curve proof on its birth digest, else BadAuth (line 1419);
///   7 per non-zero fingerprint, keccak256(pk) = keyId, else BadAuth, and then the SLH signature on the possession
///     digest, else BadAuth; an absent or failing backend is BadState (spec §5.8, lines 1470-1474 and
///     pseudocode lines 1504-1507: the key check comes before the signature check).
/// Check 5 has two BadConfig fixtures and one Duplicate fixture. Check 7 has one BadAuth fixture (a pk that does not
/// hash to the committed keyId) and one BadState fixture (a matching pk with no backend).
/// Defects are bits; a lower bit is an earlier check.
/// Fixture: n = 4, kinds 3, 4, 1, 4. The Duplicate defect is in slots 0 and 1 and the BadConfig defects of check 5 are
/// in slot 3, so a case with both shows that the BadConfig loop ends before the pairwise comparison. The BadAuth defect
/// is in slot 0, before the slots of check 5, so a case with both shows that check 5 ends before check 6. The opening
/// defects (salt, slotHash, fingerprint) enter c, and c and the account are recomputed: the target is the account of
/// the segment's own c unless the target defect is set.
/// The zero-address and slotHash mismatch fixtures have the same check 5 BadConfig in the per-slot loop.
/// The two PQ fixtures share one proof and one verifier address, which setUp leaves without code: the pqKey fixture
/// therefore already runs with the backend absent, and its BadAuth shows that the key check precedes the backend.
/// Combining the two bits builds that same case, so the pair is not run again.
/// Built pairs with identical errors: (salt, target), (salt, zero address), (salt, slotHash), (target, zero address),
/// (target, slotHash), all BadConfig; (state, pqBackend), both BadState; (curveAuth, pqKey), both BadAuth.
contract GlauxInitializeCheckOrderTest is InitMatrixKit {
    uint16 private constant D_STATE = 1 << 0; // check 1
    uint16 private constant D_GRAMMAR = 1 << 1; // check 2: one byte after the segment
    uint16 private constant D_SALT = 1 << 2; // check 3: salt != 0
    uint16 private constant D_TARGET = 1 << 3; // check 4: called on another clone
    uint16 private constant D_ZERO_ADDRESS = 1 << 4; // check 5, BadConfig: slot 3 (kind 4) holds address 0
    uint16 private constant D_SLOT_HASH = 1 << 5; // check 5, BadConfig: slotHash[3] is not slotHash(kind, key)
    uint16 private constant D_DUPLICATE = 1 << 6; // check 5, Duplicate: slot 1 (kind 4) has the address of slot 0
    uint16 private constant D_CURVE_AUTH = 1 << 7; // check 6: slot 0 signs the digest of index 1
    uint16 private constant D_PQ_KEY = 1 << 8; // check 7, BadAuth: the pk does not hash to the committed keyId
    uint16 private constant D_PQ_BACKEND = 1 << 9; // check 7, BadState: a matching pk and no backend
    uint256 private constant DEFECTS = 10;

    uint256 private constant SEED = uint256(keccak256("glaux.test.checkOrder"));

    /// @dev A built case: the birth (with its defects), the CREATE2 salt of the called clone and the calldata.
    struct OrderCase {
        BBirth b;
        bytes32 targetSalt;
        address target;
        bytes data;
    }

    function setUp() public override {
        super.setUp();
        // Check 7 backend absent, on purpose and explicitly (the base installs the real SLH verifier).
        vm.etch(SLH_VERIFIER_ADDR, hex"");
    }

    // ------------------------------------------------------------------------------------------------ rows

    /// @notice Check 1 with each later defect: BadState. Includes 1/5 with both causes and 1/6.
    function test_F25_order_stateFirst() public {
        _row(D_STATE);
    }

    /// @notice Check 2 with each later defect: BadEncoding. Includes 2/5 with both causes.
    function test_F25_order_grammarFirst() public {
        _row(D_GRAMMAR);
    }

    function test_F25_order_saltFirst() public {
        _row(D_SALT);
    }

    function test_F25_order_targetFirst() public {
        _row(D_TARGET);
    }

    /// @notice Check 5 BadConfig (zero address) with Duplicate and the later checks: BadConfig.
    function test_F25_order_zeroAddressFirst() public {
        _row(D_ZERO_ADDRESS);
    }

    /// @notice Check 5 BadConfig (slotHash mismatch) with Duplicate and the later checks: BadConfig.
    function test_F25_order_slotHashFirst() public {
        _row(D_SLOT_HASH);
    }

    function test_F25_order_duplicateFirst() public {
        _row(D_DUPLICATE);
    }

    function test_F25_order_curveAuthFirst() public {
        _row(D_CURVE_AUTH);
    }

    /// @notice Check 7, key check: keccak256(pk) != keyId is BadAuth, with no backend at the verifier address (spec
    /// r2.10 §5.8, lines 1470-1471 and 1504-1507).
    function test_F25_order_pqKeyAlone_badAuth() public {
        _run(D_PQ_KEY);
    }

    function test_F25_order_pqBackendAlone_badState() public {
        _run(D_PQ_BACKEND);
    }

    function test_F25_order_noDefect_born() public {
        OrderCase memory oc = _build(0);
        assertEq(oc.target, oc.b.acct, "no defect: the target is the segment's account");
        expectBorn(oc.b, "no defect");
    }

    // ------------------------------------------------------------------------------------------------ matrix

    /// @dev The defect alone, then the defect with every later defect of another check.
    function _row(uint16 first) private {
        _run(first);
        for (uint256 i = 0; i < DEFECTS; i++) {
            uint16 second = uint16(1 << i);
            if (second <= first || _sameCheck(first, second)) continue;
            _run(first | second);
        }
    }

    function _sameCheck(uint16 a, uint16 b) private pure returns (bool) {
        uint16 both = a | b;
        return both == (D_ZERO_ADDRESS | D_SLOT_HASH) || both == (D_PQ_KEY | D_PQ_BACKEND);
    }

    function _run(uint16 defects) private {
        OrderCase memory oc = _build(defects);
        expectInitRejected(oc.target, oc.data, _firstError(defects), _label(defects));
    }

    /// @dev The error of the lowest defect bit (bits follow the order of the checks).
    function _firstError(uint16 defects) private pure returns (bytes memory) {
        for (uint256 i = 0; i < DEFECTS; i++) {
            uint16 bit = uint16(1 << i);
            if (defects & bit != 0) return _errorOf(bit);
        }
        revert("firstError: no defect");
    }

    function _errorOf(uint16 bit) private pure returns (bytes memory) {
        if (bit == D_STATE || bit == D_PQ_BACKEND) return errBadState();
        if (bit == D_GRAMMAR) return errBadEncoding();
        if (bit == D_DUPLICATE) return errDuplicate();
        if (bit == D_CURVE_AUTH || bit == D_PQ_KEY) return errBadAuth();
        return errBadConfig();
    }

    function _label(uint16 defects) private pure returns (string memory s) {
        s = "defects:";
        for (uint256 i = 0; i < DEFECTS; i++) {
            if (defects & (1 << i) != 0) s = string.concat(s, " ", _name(i));
        }
    }

    function _name(uint256 i) private pure returns (string memory) {
        if (i == 0) return "state";
        if (i == 1) return "grammar";
        if (i == 2) return "salt";
        if (i == 3) return "target";
        if (i == 4) return "zeroAddress";
        if (i == 5) return "slotHash";
        if (i == 6) return "duplicate";
        if (i == 7) return "curveAuth";
        if (i == 8) return "pqKey";
        return "pqBackend";
    }

    // ------------------------------------------------------------------------------------------------ builder

    function _build(uint16 defects) private returns (OrderCase memory oc) {
        BBirth memory b;
        b.n = 4;
        uint8[4] memory kinds = [uint8(3), 4, 1, 4];
        for (uint256 j = 0; j < 4; j++) {
            b.keys[j] = makeKey(kinds[j], uint256(keccak256(abi.encode(SEED, j))));
        }
        _keyDefects(b, defects);
        b.h = birthOpening(4, b.keys);
        bytes memory pq = _openingDefects(b, defects);
        b.c = commitmentOf(b.h);
        b.acct = cloneAddress(b.c);
        oc.targetSalt = defects & D_TARGET != 0 ? bytes32(uint256(b.c) ^ 1) : b.c;
        oc.target = cloneAddress(oc.targetSalt);
        _signProofs(b, oc.target, defects);
        b.segment = bytes.concat(rebuildSegment(b), pq);
        if (defects & D_PQ_KEY != 0) {
            uint256 pkAt = b.segment.length - PQ_SIG_LENGTH + 1;
            b.segment[pkAt] = bytes1(uint8(b.segment[pkAt]) ^ 0x01);
        }
        if (defects & D_GRAMMAR != 0) b.segment = bytes.concat(b.segment, hex"00");
        oc.b = b;
        // Cases of one row may share a target: the clone is created once and every earlier call has rolled back.
        if (oc.target.code.length == 0) createClone(oc.targetSalt);
        // An already born account: initialize must stop at check 1.
        if (defects & D_STATE != 0) vm.store(oc.target, bytes32(STATE_SLOT), bytes32(birthWord(oc.targetSalt)));
        oc.data = initCalldata(b.segment);
    }

    /// @dev Duplicate: slot 1 (kind 4) takes the address and private key of slot 0 (kind 3), so its proof stays valid.
    /// Zero address: slot 3 (kind 4) holds 20 zero bytes, committed consistently as slotHash(4, 0); its proof keeps
    /// the signature of the original private key, which no zero address can match (spec §5.2, line 1117).
    function _keyDefects(BBirth memory b, uint16 defects) private pure {
        if (defects & D_DUPLICATE != 0) b.keys[1] = BKey(4, b.keys[0].sk, bytes.concat(b.keys[0].key));
        if (defects & D_ZERO_ADDRESS != 0) b.keys[3] = BKey(4, b.keys[3].sk, new bytes(20));
    }

    /// @dev Fingerprint at position 0 (m = 1, epoch 1, keyId = keccak256(pk)) for both check-7 defects; salt; the
    /// slotHash of slot 3 replaced. Returns BirthPqProofs.
    function _openingDefects(BBirth memory b, uint16 defects) private pure returns (bytes memory pq) {
        if (defects & (D_PQ_KEY | D_PQ_BACKEND) != 0) {
            Rng memory r = Rng(keccak256("glaux.test.checkOrder.pq"));
            EPqSig memory p = GlauxGen.makePqSig(r, 0);
            b.h.keyIds[0] = keccak256(abi.encodePacked(p.pk));
            b.h.pqEpoch = 1;
            pq = GlauxEncoder.pqSig(p);
        }
        if (defects & D_SALT != 0) b.h.salt = keccak256("glaux.test.checkOrder.salt");
        if (defects & D_SLOT_HASH != 0) b.h.slotHashes[3] = keccak256("glaux.test.checkOrder.slotHash");
    }

    /// @dev Sign for the called clone in both wrappers so a wrong CREATE2 target only fails check 4.
    /// Retain the opening commitment and subject; the curve defect changes only the signed index of slot 0.
    function _signProofs(BBirth memory b, address target, uint16 defects) private pure {
        for (uint256 j = 0; j < 4; j++) {
            uint8 index = j == 0 && defects & D_CURVE_AUTH != 0 ? uint8(1) : uint8(j);
            bytes32 structHash = keccak256(abi.encode(BIRTH_TYPEHASH, b.c, index, b.h.slotHashes[j]));
            bytes32 d = wrapFor(target, structHash);
            b.proofs[j] = curveProof(b.keys[j], signCurve(b.keys[j], target, d));
        }
    }
}
