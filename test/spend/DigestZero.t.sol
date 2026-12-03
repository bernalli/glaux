// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {ESig, EUpdate, GlauxEncoder} from "../lib/GlauxEncoder.sol";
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

/// @notice Zero-digest forgeries at both curve entry points of the account: SEL_SPEND (SPEND step 9) and SEL_CONFIG
/// (CONFIG step 11 for sig0 and sig1, step 12 for the possession signature of the candidate).
/// @dev For a raw ECDSA digest h = 0 mod n the verification no longer depends on the message: u1 = h / s = 0, so the
/// check is x((r / s) * Q) = r mod n. From the public key Q alone one picks k, sets R = k * Q, r = x(R) mod n and
/// s = r / k mod n, and (r, s) verifies for h = 0 and for h = n (secp256k1: in the low-s form, with the v of R).
/// The cheatcodes have no point multiplication, so the test gets R = k * Q as the public key of k * sk mod n; the
/// forged values never use a digest. Every test first proves on the backend itself that its vector is a real forgery
/// for its h: `ecrecover(h, v, r, s)` returns the signer (secp256k1), the P-256 software verifier answers 1 on
/// (h, r, s, Q), and so does the verifier at 0x100 whenever 0x100 answers a known valid vector.
/// The account only verifies digests it computes itself (keccak outputs), so the forged signature put in place of the
/// right one must revert with exactly BadAuth and leave the state word, PQ root, balance, code and the call recipient
/// unchanged; the unmutated operation is then accepted, so nothing else in the calldata was wrong.
/// Kinds 2 (WebAuthn: the curve signs sha256(authenticatorData || sha256(clientDataJSON))) and 4 (EIP-712 envelope
/// around d) rehash d before the curve check, so a zero digest cannot reach the curve through them. The same forged
/// r, s inside a well-formed envelope of kind 2 or 4 is still sent: it fails unless an implementation skipped the
/// kind's own message construction.
/// The forgery stays local; the shared birth kit's `forgedZeroDigest` is not used, for three reasons. Its key has no
/// private key, so the slot holding it could not sign the unmutated control operation, and a forged possession
/// signature could not be followed by an accepted change. It gives one vector for d = 0 only, while each test here
/// sends h = 0 and h = n, each proven on the backends. It lives in the GlauxTestBase hierarchy, which CurveTokenWorld
/// does not extend.
contract DigestZeroTest is CurveTokenWorld {
    // ------------------------------------------------------------------------------------------------ constants

    /// @dev The address of the RIP-7212 / EIP-7951 P-256 precompile.
    address internal constant P256_NATIVE = address(uint160(0x100));

    uint8 internal constant P256 = CurveSigner.KIND_P256_RAW;
    uint8 internal constant SECP = CurveSigner.KIND_SECP256K1_RAW;
    uint8 internal constant WEBAUTHN = CurveSigner.KIND_P256_WEBAUTHN;
    uint8 internal constant EIP712 = CurveSigner.KIND_SECP256K1_EIP712;

    uint64 internal constant START_NONCE = 11;
    uint16 internal constant START_UPDATE_NONCE = 5;
    uint256 internal constant FUNDS = 1 ether;
    uint256 internal constant CALLVALUE = 0.25 ether;
    uint256 internal constant SENT = 1000;
    bytes internal constant CALL_DATA = hex"c0ffee";

    /// @dev Positions of the forged signature in a change: sig0, sig1, possession.
    uint8 internal constant AT_SIG0 = 0;
    uint8 internal constant AT_SIG1 = 1;
    uint8 internal constant AT_POSSESSION = 2;

    /// @dev Zero digests per curve (h = 0 and h = n), each with its own forged vector, and callvalues 0 and > 0.
    uint256 internal constant ZERO_DIGESTS = 2;
    uint256 internal constant VALUES = 2;

    /// @dev Secret of the known valid P-256 vector that tells whether 0x100 answers.
    uint256 internal constant KNOWN_P256_SK = 0x1d1e5c3a5b7f0e2d4c6b8a9f0e1d2c3b4a5968778695a4b3c2d1e0f1a2b3c4d5;

    // ============================================================================================ SEL_SPEND

    // Step 9, kind 1 in sig0 and in sig1, h = 0 and h = n. 0x100 is empty (prague), so the account falls back to the
    // software verifier; on an EVM where 0x100 answers natively the precondition also covers the native backend.
    function test_SPEND_9_badAuth_zeroDigestForgeryP256SoftBackend() public {
        _useSoftBackend();
        _spendCases(P256, "dz.spend.p256.soft");
    }

    // Step 9, kind 1 in sig0 and in sig1, h = 0 and h = n, with a verifier answering at 0x100: the native precompile
    // where the EVM has it, else the software verifier code placed at 0x100.
    function test_SPEND_9_badAuth_zeroDigestForgeryP256PrecompileBackend() public {
        _usePrecompileBackend();
        _spendCases(P256, "dz.spend.p256.native");
    }

    // Step 9, kind 3 in sig0 and in sig1, h = 0 and h = n (low s).
    function test_SPEND_9_badAuth_zeroDigestForgerySecp256k1() public {
        _spendCases(SECP, "dz.spend.secp");
    }

    // =========================================================================================== SEL_CONFIG

    // Step 11, kind 1 in sig0 and in sig1, software backend (see the spend case).
    function test_CONFIG_11_badAuth_zeroDigestForgeryP256SoftBackend() public {
        _useSoftBackend();
        _configCases(P256, AT_SIG0, "dz.config.p256.soft.sig0");
        _configCases(P256, AT_SIG1, "dz.config.p256.soft.sig1");
    }

    // Step 11, kind 1 in sig0 and in sig1, verifier answering at 0x100.
    function test_CONFIG_11_badAuth_zeroDigestForgeryP256PrecompileBackend() public {
        _usePrecompileBackend();
        _configCases(P256, AT_SIG0, "dz.config.p256.native.sig0");
        _configCases(P256, AT_SIG1, "dz.config.p256.native.sig1");
    }

    // Step 11, kind 3 in sig0 and in sig1.
    function test_CONFIG_11_badAuth_zeroDigestForgerySecp256k1() public {
        _configCases(SECP, AT_SIG0, "dz.config.secp.sig0");
        _configCases(SECP, AT_SIG1, "dz.config.secp.sig1");
    }

    // Step 12, a kind 1 candidate whose possession signature is forged from its public key; sig0 and sig1 are valid.
    function test_CONFIG_12_badAuth_zeroDigestForgeryPossessionP256SoftBackend() public {
        _useSoftBackend();
        _configCases(P256, AT_POSSESSION, "dz.config.p256.soft.new");
    }

    // Step 12, kind 1 candidate, verifier answering at 0x100.
    function test_CONFIG_12_badAuth_zeroDigestForgeryPossessionP256PrecompileBackend() public {
        _usePrecompileBackend();
        _configCases(P256, AT_POSSESSION, "dz.config.p256.native.new");
    }

    // Step 12, kind 3 candidate.
    function test_CONFIG_12_badAuth_zeroDigestForgeryPossessionSecp256k1() public {
        _configCases(SECP, AT_POSSESSION, "dz.config.secp.new");
    }

    // ======================================================================================== kind envelopes

    // Step 9, kind 2 in sig0 and in sig1: the forged r, s of the slot key (valid on the zero message) inside a
    // well-formed WebAuthn envelope (UP | UV, 37-byte authenticatorData, default fields). Software backend.
    function test_SPEND_9_badAuth_zeroDigestForgeryInWebauthnEnvelope() public {
        _useSoftBackend();
        _spendCases(WEBAUTHN, "dz.spend.webauthn");
    }

    // Step 9, kind 4 in sig0 and in sig1: the forged r, vs of the slot address (ecrecover on the zero message returns
    // it) sent as an EIP-712 signature.
    function test_SPEND_9_badAuth_zeroDigestForgeryInEip712Envelope() public {
        _spendCases(EIP712, "dz.spend.eip712");
    }

    // Step 11, kind 2 in sig0 and in sig1, software backend.
    function test_CONFIG_11_badAuth_zeroDigestForgeryInWebauthnEnvelope() public {
        _useSoftBackend();
        _configCases(WEBAUTHN, AT_SIG0, "dz.config.webauthn.sig0");
        _configCases(WEBAUTHN, AT_SIG1, "dz.config.webauthn.sig1");
    }

    // Step 11, kind 4 in sig0 and in sig1.
    function test_CONFIG_11_badAuth_zeroDigestForgeryInEip712Envelope() public {
        _configCases(EIP712, AT_SIG0, "dz.config.eip712.sig0");
        _configCases(EIP712, AT_SIG1, "dz.config.eip712.sig1");
    }

    // Step 12, a kind 2 candidate, software backend.
    function test_CONFIG_12_badAuth_zeroDigestForgeryPossessionInWebauthnEnvelope() public {
        _useSoftBackend();
        _configCases(WEBAUTHN, AT_POSSESSION, "dz.config.webauthn.new");
    }

    // Step 12, a kind 4 candidate.
    function test_CONFIG_12_badAuth_zeroDigestForgeryPossessionInEip712Envelope() public {
        _configCases(EIP712, AT_POSSESSION, "dz.config.eip712.new");
    }

    // ============================================================================================== cases

    /// @dev For the forged kind at revealed slot 0 and at revealed slot 1: every zero digest with its own forged
    /// vector in place of the right signature, rejected with both callvalues; then the right spend is accepted.
    function _spendCases(uint8 kind, bytes32 tag) internal {
        uint256 rejected;
        for (uint8 pos = 0; pos < 2; pos++) {
            Acct memory a = _zeroAccount(kind, pos, keccak256(abi.encode(tag, pos)));
            address recipient = _recipient(tag, pos);
            SpendOp memory op = _spendOp(a, 0, 1, CurveOps.oneCall(recipient, SENT, CALL_DATA));
            for (uint256 z = 0; z < ZERO_DIGESTS; z++) {
                ESig memory forged = _forged(kind, a.sks[pos], _zeroDigest(kind, z), keccak256(abi.encode(tag, pos, z)));
                bytes memory cd = pos == 0
                    ? GlauxEncoder.opSpend(op.validUntil, op.opening, forged, op.sig1, op.calls)
                    : GlauxEncoder.opSpend(op.validUntil, op.opening, op.sig0, forged, op.calls);
                rejected += _rejectBothValues(a.addr, recipient, cd);
            }
            _spendAcceptedControl(a, op, recipient);
        }
        assertEq(rejected, 2 * ZERO_DIGESTS * VALUES, "rejections");
    }

    /// @dev A REPLACE of slot 2 by a candidate of `kind`, signed by slots 0 and 1, with the forged kind at the signer
    /// slot `at` (or the candidate when `at` is AT_POSSESSION): every zero digest with its own forged vector in place
    /// of the right signature, rejected with both callvalues; then the right change is accepted.
    function _configCases(uint8 kind, uint8 at, bytes32 tag) internal {
        uint256 rejected;
        Acct memory a = _zeroAccount(kind, at == AT_POSSESSION ? AT_SIG0 : at, tag);
        uint256 candidate = CurveModel.deriveKey(keccak256(abi.encode("glaux.test.zero-digest.candidate", tag)), 0);
        bytes32 newSalt = keccak256(abi.encode("glaux.test.zero-digest.new-salt", tag));
        ConfigOp memory op = _replaceOp(a, 0, 1, 2, kind, candidate, newSalt);
        assertTrue(op.next.n == 3, "fixture: the REPLACE breaks the index rule");
        for (uint256 z = 0; z < ZERO_DIGESTS; z++) {
            // The forged signature is built before the slot choice: inline in each branch it exceeds the stack.
            uint256 sk = at == AT_SIG0 ? a.sks[0] : at == AT_SIG1 ? a.sks[1] : candidate;
            ESig memory forged = _forged(kind, sk, _zeroDigest(kind, z), keccak256(abi.encode(tag, z)));
            EUpdate memory u = op.u;
            bytes memory cd;
            if (at == AT_SIG0) cd = _configWith(op, forged, u.sig1, u.newSig);
            else if (at == AT_SIG1) cd = _configWith(op, u.sig0, forged, u.newSig);
            else cd = _configWith(op, u.sig0, u.sig1, forged);
            rejected += _rejectBothValues(a.addr, address(0), cd);
        }
        _configAcceptedControl(a, op);
        assertEq(rejected, ZERO_DIGESTS * VALUES, "rejections");
    }

    /// @dev n = 3: `kind` at slot `pos` (0 or 1), the raw kind of the other curve at the other signer slot, kind 2 at
    /// slot 2 (kind 4 at slot 3 is ignored); reserve at positions 0 and 1; funded.
    function _zeroAccount(uint8 kind, uint8 pos, bytes32 seed) internal returns (Acct memory a) {
        uint8 other = _isP256(kind) ? SECP : P256;
        uint8[4] memory kinds = [other, other, WEBAUTHN, EIP712];
        kinds[pos] = kind;
        AccountSpec memory s = CurveModel.defaultSpec(keccak256(abi.encode("glaux.test.zero-digest", seed)), 3, kinds);
        s.nonce = START_NONCE;
        s.updateNonce = START_UPDATE_NONCE;
        a = _createAccount(s);
        vm.deal(a.addr, FUNDS);
        _fundTokens(a.addr);
    }

    // ============================================================================================ forgery

    /// @dev The zero digests of the curve of `kind`: h = 0 (z = 0) and h = n (z = 1).
    function _zeroDigest(uint8 kind, uint256 z) internal pure returns (bytes32) {
        if (z == 0) return bytes32(0);
        return bytes32(_isP256(kind) ? CurveSigner.P256_N : CurveSigner.SECP_N);
    }

    /// @dev Kinds 1 and 2 sign on P-256, kinds 3 and 4 on secp256k1.
    function _isP256(uint8 kind) internal pure returns (bool) {
        return kind == P256 || kind == WEBAUTHN;
    }

    /// @dev A signature of `kind` forged from the public key of `sk` (k from `seed`), proven on the backend to verify
    /// for the zero digest `h` on its curve. For kind 2 the forged r, s go inside the default well-formed WebAuthn
    /// envelope; for kind 4 the forged r, vs are the whole signature.
    function _forged(uint8 kind, uint256 sk, bytes32 h, bytes32 seed) internal returns (ESig memory sig) {
        sig.kind = kind;
        if (_isP256(kind)) {
            (sig.r, sig.s) = _forgeP256(sk, seed);
            _assertP256Forgery(sk, h, sig.r, sig.s);
        } else {
            (sig.r, sig.s) = _forgeSecp(sk, seed);
            _assertSecpForgery(sk, h, sig.r, sig.s);
        }
        if (kind == WEBAUTHN) {
            sig.authenticatorData = CurveSigner.authenticatorData(CurveSigner.FLAGS_UP_UV, CurveSigner.AD_LEN_MIN);
            sig.fields = CurveSigner.DEFAULT_FIELDS;
        }
    }

    /// @dev r = x(k * Q) mod n, s = r / k mod n, low form (n - s verifies as well).
    function _forgeP256(uint256 sk, bytes32 seed) internal pure returns (bytes32, bytes32) {
        uint256 n = CurveSigner.P256_N;
        for (uint256 t = 0;; t++) {
            uint256 k = 1 + uint256(keccak256(abi.encode(seed, t))) % (n - 1);
            (uint256 rx,) = vm.publicKeyP256(mulmod(k, sk, n));
            uint256 r = rx % n;
            if (r == 0) continue;
            uint256 s = mulmod(r, _inverse(k, n), n);
            if (s > n / 2) s = n - s;
            return (bytes32(r), bytes32(s));
        }
    }

    /// @dev r = x(k * Q) (retried when x >= N, which ecrecover cannot express), s = r / k mod N, v from the parity of
    /// y(R); turned into the low-s form (s -> N - s flips v) and packed as EIP-2098 (r, vs).
    function _forgeSecp(uint256 sk, bytes32 seed) internal returns (bytes32, bytes32) {
        uint256 n = CurveSigner.SECP_N;
        for (uint256 t = 0;; t++) {
            uint256 k = 1 + uint256(keccak256(abi.encode(seed, t))) % (n - 1);
            Vm.Wallet memory w = vm.createWallet(mulmod(k, sk, n));
            uint256 r = w.publicKeyX;
            if (r == 0 || r >= n) continue;
            bool odd = (w.publicKeyY & 1) == 1;
            uint256 s = mulmod(r, _inverse(k, n), n);
            if (s > CurveSigner.SECP_HALF_N) {
                s = n - s;
                odd = !odd;
            }
            return (bytes32(r), bytes32(s | (odd ? uint256(1) << 255 : 0)));
        }
    }

    /// @dev a^(m - 2) mod m (m prime, a not 0 mod m).
    function _inverse(uint256 a, uint256 m) internal pure returns (uint256 r) {
        r = 1;
        uint256 b = a % m;
        for (uint256 e = m - 2; e > 0; e >>= 1) {
            if ((e & 1) == 1) r = mulmod(r, b, m);
            b = mulmod(b, b, m);
        }
    }

    /// @dev Precondition: the software verifier answers 1 on (h, r, s, Q), and so does 0x100 when it answers at all.
    function _assertP256Forgery(uint256 sk, bytes32 h, bytes32 r, bytes32 s) internal view {
        (uint256 x, uint256 y) = vm.publicKeyP256(sk);
        assertTrue(_p256Answers(P256_SOFT, h, r, s, x, y), "precondition: not a forgery on the software verifier");
        if (_precompileAnswers()) {
            assertTrue(_p256Answers(P256_NATIVE, h, r, s, x, y), "precondition: not a forgery on 0x100");
        }
    }

    /// @dev Precondition: ecrecover(h, v, r, s) is the signer, and the EIP-2098 form passes the range and low-s rules.
    function _assertSecpForgery(uint256 sk, bytes32 h, bytes32 r, bytes32 vs) internal pure {
        address signer = vm.addr(sk);
        uint8 v = uint8(uint256(vs) >> 255) + 27;
        bytes32 s = bytes32(uint256(vs) & ((uint256(1) << 255) - 1));
        assertEq(ecrecover(h, v, r, s), signer, "precondition: ecrecover does not return the signer");
        assertEq(CurveSigner.recover(h, r, vs), signer, "precondition: not a low-s EIP-2098 forgery");
    }

    // ============================================================================================ backends

    /// @dev Exactly 32 bytes equal to 1 from `verifier` on the 160-byte RIP-7212 input.
    function _p256Answers(address verifier, bytes32 h, bytes32 r, bytes32 s, uint256 x, uint256 y)
        internal
        view
        returns (bool)
    {
        (bool ok, bytes memory ret) = verifier.staticcall(abi.encodePacked(h, r, s, x, y));
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    /// @dev Whether 0x100 accepts a known valid P-256 vector.
    function _precompileAnswers() internal view returns (bool) {
        bytes32 h = keccak256("glaux.test.zero-digest.known-p256-vector");
        (bytes32 r, bytes32 s) = vm.signP256(KNOWN_P256_SK, h);
        (uint256 x, uint256 y) = vm.publicKeyP256(KNOWN_P256_SK);
        return _p256Answers(P256_NATIVE, h, r, s, x, y);
    }

    /// @dev 0x100 is left as the EVM gives it: empty on prague (the account then uses the software verifier).
    function _useSoftBackend() internal view {
        if (!_precompileAnswers()) assertEq(P256_NATIVE.code.length, 0, "fixture: 0x100 holds code");
    }

    /// @dev A verifier answers at 0x100: the native precompile when the EVM has one, else the software verifier code.
    function _usePrecompileBackend() internal {
        if (!_precompileAnswers()) vm.etch(P256_NATIVE, P256_SOFT.code);
        assertTrue(_precompileAnswers(), "fixture: 0x100 does not answer a known valid vector");
    }

    // ========================================================================================= assertions

    /// @dev `cd` reverts with exactly BadAuth with callvalue 0 and CALLVALUE; the account and `recipient` are
    /// unchanged. Returns the number of rejections.
    function _rejectBothValues(address account, address recipient, bytes memory cd) internal returns (uint256) {
        uint256[2] memory values = [uint256(0), CALLVALUE];
        for (uint256 i = 0; i < values.length; i++) {
            AccountSnap memory s = _snap(account);
            uint256 paid = recipient.balance;
            _expectPreAuthReject(account, values[i], cd, errBadAuth());
            _assertUnchanged(account, s);
            assertEq(recipient.balance, paid, "rejected: recipient paid");
        }
        return values.length;
    }

    /// @dev Control: the unmutated spend is accepted (state word + 1, recipient paid).
    function _spendAcceptedControl(Acct memory a, SpendOp memory op, address recipient) internal {
        uint256 st = _state(a.addr);
        uint256 paid = recipient.balance;
        _callOk(a.addr, 0, CurveOps.encodeSpend(op));
        assertEq(_state(a.addr), CurveRef.stateAfterSpend(st), "control: spend state word");
        assertEq(recipient.balance, paid + SENT, "control: recipient not paid");
    }

    /// @dev Control: the unmutated change is accepted (new commitment, updateNonce + 1).
    function _configAcceptedControl(Acct memory a, ConfigOp memory op) internal {
        uint256 st = _state(a.addr);
        _callOk(a.addr, 0, CurveOps.encodeConfig(op));
        assertEq(_state(a.addr), CurveRef.stateAfterConfig(st, op.next.c), "control: change state word");
    }

    // ============================================================================================== small

    /// @dev The change calldata of `op` with sig0, sig1 and possession signature replaced; `op` is left as it was.
    function _configWith(ConfigOp memory op, ESig memory s0, ESig memory s1, ESig memory ns)
        internal
        pure
        returns (bytes memory out)
    {
        EUpdate memory u = op.u;
        (ESig memory keep0, ESig memory keep1, ESig memory keepNew) = (u.sig0, u.sig1, u.newSig);
        (u.sig0, u.sig1, u.newSig) = (s0, s1, ns);
        out = CurveOps.encodeConfig(op);
        (u.sig0, u.sig1, u.newSig) = (keep0, keep1, keepNew);
    }

    function _recipient(bytes32 tag, uint8 pos) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encode("glaux.test.zero-digest.recipient", tag, pos)))));
    }

    struct ZeroBundle {
        Acct account;
        ConfigOp change;
        SpendOp spend;
        address recipient;
    }

    function test_UPDSPEND_3_4_badAuth_zeroDigestP256Soft() public {
        _useSoftBackend();
        _zeroBundles(P256, "dz.bundle.p256.soft");
    }

    function test_UPDSPEND_3_4_badAuth_zeroDigestP256Precompile() public {
        _usePrecompileBackend();
        _zeroBundles(P256, "dz.bundle.p256.precompile");
    }

    function test_UPDSPEND_3_4_badAuth_zeroDigestSecp256k1() public {
        _zeroBundles(SECP, "dz.bundle.secp");
    }

    function _zeroBundles(uint8 kind, bytes32 tag) internal {
        for (uint8 at = 0; at < 5; at++) {
            _zeroBundlePosition(kind, at, keccak256(abi.encode(tag, at)));
        }
    }

    // Positions 0/1/2: change sig0/sig1/possession; 3/4: final spend sig0/sig1.
    function _zeroBundlePosition(uint8 kind, uint8 at, bytes32 tag) internal {
        ZeroBundle memory b;
        b.account = _zeroAccount(kind, at == 1 || at == 4 ? 1 : 0, tag);
        b.recipient = _recipient(tag, at);
        b.change = _replaceOp(
            b.account, 0, 1, 2, kind, CurveModel.deriveKey(tag, 17), keccak256(abi.encode("bundle salt", tag))
        );
        b.spend = CurveOps.spend(
            b.change.next,
            0,
            1,
            DEFAULT_VALID_UNTIL,
            CurveOps.oneCall(b.recipient, SENT, CALL_DATA),
            _nonce(b.account.addr),
            block.chainid
        );

        uint256 sk = at == 2 ? b.change.newSk : b.account.sks[at == 1 || at == 4 ? 1 : 0];

        for (uint256 z = 0; z < ZERO_DIGESTS; z++) {
            ESig memory forged = _forged(kind, sk, _zeroDigest(kind, z), keccak256(abi.encode(tag, z)));
            _rejectBothValues(b.account.addr, b.recipient, _zeroBundleBytes(b, at, forged));
        }

        uint256 st = _state(b.account.addr);
        uint256 paid = b.recipient.balance;
        _callOk(b.account.addr, 0, _zeroBundleBytes(b, 5, b.spend.sig0));
        assertEq(
            _state(b.account.addr),
            CurveRef.stateAfterSpend(CurveRef.stateAfterConfig(st, b.change.next.c)),
            "control: bundle state"
        );
        assertEq(b.recipient.balance, paid + SENT, "control: bundle payment");
        assertEq(_pqRootStored(b.account.addr), b.account.pqRoot, "control: bundle root");
    }

    function _zeroBundleBytes(ZeroBundle memory b, uint8 at, ESig memory forged)
        internal
        pure
        returns (bytes memory out)
    {
        EUpdate memory u = b.change.u;
        (ESig memory keep0, ESig memory keep1, ESig memory keepNew) = (u.sig0, u.sig1, u.newSig);
        if (at == 0) u.sig0 = forged;
        else if (at == 1) u.sig1 = forged;
        else if (at == 2) u.newSig = forged;

        EUpdate[] memory blocks = new EUpdate[](1);
        blocks[0] = u;
        out = GlauxEncoder.opUpdateSpend(
            blocks,
            GlauxEncoder.spendBody(
                b.spend.validUntil,
                b.spend.opening,
                at == 3 ? forged : b.spend.sig0,
                at == 4 ? forged : b.spend.sig1,
                b.spend.calls
            )
        );
        (u.sig0, u.sig1, u.newSig) = (keep0, keep1, keepNew);
    }
}
