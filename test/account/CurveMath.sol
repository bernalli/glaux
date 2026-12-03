// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @dev A short Weierstrass curve y^2 = x^3 + a*x + b over F_p, with a base point G of prime order n.
struct WCurve {
    uint256 p;
    uint256 a;
    uint256 b;
    uint256 n;
    uint256 gx;
    uint256 gy;
}

/// @notice Test-side elliptic-curve arithmetic for secp256r1 and secp256k1: point addition and ECDSA verification
/// written from the textbook formulas, in Jacobian coordinates, with modular inverses by Fermat's little theorem.
/// @dev Independent of every verifier the account can use: it calls no precompile (neither 0x100 nor ecrecover nor
/// modexp) and shares no code with the vendored software verifier, so a test can check a signature with it and
/// compare with the account's verdict. Test only; not constant time.
library CurveMath {
    /// @dev secp256r1 (NIST P-256), SEC 2 v2 §2.4.2 / FIPS 186-4 D.1.2.3.
    function secp256r1() internal pure returns (WCurve memory c) {
        c.p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff;
        c.a = 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc;
        c.b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b;
        c.n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
        c.gx = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296;
        c.gy = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5;
    }

    /// @dev secp256k1, SEC 2 v2 §2.4.1.
    function secp256k1() internal pure returns (WCurve memory c) {
        c.p = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f;
        c.a = 0;
        c.b = 7;
        c.n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
        c.gx = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798;
        c.gy = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8;
    }

    // ------------------------------------------------------------------------------------------------ field

    function powMod(uint256 base, uint256 e, uint256 m) internal pure returns (uint256 r) {
        r = 1;
        base %= m;
        while (e != 0) {
            if (e & 1 == 1) r = mulmod(r, base, m);
            base = mulmod(base, base, m);
            e >>= 1;
        }
    }

    /// @dev x^-1 mod m for a prime m.
    function invMod(uint256 x, uint256 m) internal pure returns (uint256) {
        require(x % m != 0, "invMod: zero has no inverse");
        return powMod(x, m - 2, m);
    }

    // ------------------------------------------------------------------------------------------------ points

    function onCurve(WCurve memory c, uint256 x, uint256 y) internal pure returns (bool) {
        if (x >= c.p || y >= c.p) return false;
        uint256 p = c.p;
        uint256 rhs = addmod(mulmod(mulmod(x, x, p), x, p), addmod(mulmod(c.a, x, p), c.b, p), p);
        return mulmod(y, y, p) == rhs;
    }

    /// @notice The affine sum of two affine points; reverts when it is the point at infinity.
    function add(WCurve memory c, uint256 x1, uint256 y1, uint256 x2, uint256 y2)
        internal
        pure
        returns (uint256, uint256)
    {
        uint256[3] memory pt = [x1, y1, 1];
        _addAffine(pt, x2, y2, c);
        require(pt[2] != 0, "add: point at infinity");
        return _toAffine(pt, c.p);
    }

    /// @notice ECDSA verification of (r, s) on the message integer z under the public point (qx, qy): with
    /// w = s^-1 mod n, the x coordinate of (z*w)*G + (r*w)*Q, reduced mod n, must equal r (SEC 1 v2 §4.1.4).
    function verify(WCurve memory c, uint256 z, uint256 r, uint256 s, uint256 qx, uint256 qy)
        internal
        pure
        returns (bool)
    {
        uint256 n = c.n;
        if (r == 0 || r >= n || s == 0 || s >= n) return false;
        if (!onCurve(c, qx, qy)) return false;
        uint256 w = invMod(s, n);
        uint256[3] memory pt = _mulAdd(c, mulmod(z % n, w, n), mulmod(r, w, n), qx, qy);
        if (pt[2] == 0) return false;
        (uint256 x,) = _toAffine(pt, c.p);
        return x % n == r;
    }

    // ------------------------------------------------------------------------------------------------ Jacobian

    /// @dev u1*G + u2*Q by a joint double-and-add from the top bit. pt = (X, Y, Z), Z = 0 is the point at infinity.
    function _mulAdd(WCurve memory c, uint256 u1, uint256 u2, uint256 qx, uint256 qy)
        private
        pure
        returns (uint256[3] memory pt)
    {
        for (uint256 i = 256; i != 0;) {
            unchecked {
                --i;
            }
            _double(pt, c);
            if ((u1 >> i) & 1 == 1) _addAffine(pt, c.gx, c.gy, c);
            if ((u2 >> i) & 1 == 1) _addAffine(pt, qx, qy, c);
        }
    }

    /// @dev pt = 2*pt: S = 4*X*Y^2, M = 3*X^2 + a*Z^4, X' = M^2 - 2*S, Y' = M*(S - X') - 8*Y^4, Z' = 2*Y*Z.
    function _double(uint256[3] memory pt, WCurve memory c) private pure {
        uint256 z = pt[2];
        if (z == 0) return;
        uint256 y = pt[1];
        if (y == 0) {
            pt[2] = 0;
            return;
        }
        uint256 p = c.p;
        uint256 x = pt[0];
        uint256 yy = mulmod(y, y, p);
        uint256 s = mulmod(4, mulmod(x, yy, p), p);
        uint256 m;
        {
            uint256 zz = mulmod(z, z, p);
            m = addmod(mulmod(3, mulmod(x, x, p), p), mulmod(c.a, mulmod(zz, zz, p), p), p);
        }
        uint256 x3 = addmod(mulmod(m, m, p), p - mulmod(2, s, p), p);
        pt[0] = x3;
        pt[1] = addmod(mulmod(m, addmod(s, p - x3, p), p), p - mulmod(8, mulmod(yy, yy, p), p), p);
        pt[2] = mulmod(2, mulmod(y, z, p), p);
    }

    /// @dev pt = pt + (x2, y2), the second point affine: U2 = x2*Z^2, S2 = y2*Z^3, H = U2 - X, R = S2 - Y,
    /// X' = R^2 - H^3 - 2*X*H^2, Y' = R*(X*H^2 - X') - Y*H^3, Z' = Z*H. Equal points are doubled; opposite points
    /// give the point at infinity.
    function _addAffine(uint256[3] memory pt, uint256 x2, uint256 y2, WCurve memory c) private pure {
        uint256 z1 = pt[2];
        if (z1 == 0) {
            pt[0] = x2;
            pt[1] = y2;
            pt[2] = 1;
            return;
        }
        uint256 p = c.p;
        uint256 h;
        uint256 r;
        {
            uint256 zz = mulmod(z1, z1, p);
            h = addmod(mulmod(x2, zz, p), p - pt[0], p);
            r = addmod(mulmod(y2, mulmod(zz, z1, p), p), p - pt[1], p);
        }
        if (h == 0) {
            if (r == 0) _double(pt, c);
            else pt[2] = 0;
            return;
        }
        uint256 hh = mulmod(h, h, p);
        uint256 v = mulmod(pt[0], hh, p);
        hh = mulmod(hh, h, p);
        uint256 x3 = addmod(mulmod(r, r, p), p - addmod(hh, mulmod(2, v, p), p), p);
        uint256 yh = mulmod(pt[1], hh, p);
        pt[1] = addmod(mulmod(r, addmod(v, p - x3, p), p), p - yh, p);
        pt[0] = x3;
        pt[2] = mulmod(z1, h, p);
    }

    function _toAffine(uint256[3] memory pt, uint256 p) private pure returns (uint256 x, uint256 y) {
        uint256 zi = invMod(pt[2], p);
        uint256 zi2 = mulmod(zi, zi, p);
        x = mulmod(pt[0], zi2, p);
        y = mulmod(pt[1], mulmod(zi2, zi, p), p);
    }
}
