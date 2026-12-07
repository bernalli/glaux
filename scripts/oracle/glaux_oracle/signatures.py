"""The curve signature dispatcher of the four key kinds (spec §5.2).

`verify(kind, key, d, sig, account)` answers whether `sig` is a valid signature of
the revealed `key` over the word `d`. For kinds 1 to 3, `d` is the account digest:

- kind 1, P256_RAW: P-256 on `d`;
- kind 2, P256_WEBAUTHN: `37 <= len(authenticatorData) <= 255`, clientDataJSON at
  most 2,048 bytes, flags UP and UV set (`authenticatorData[32] & 0x05 == 0x05`), and
  P-256 on `sha256(authenticatorData ‖ sha256(clientDataJSON(d, fields)))`;
- kind 3, SECP256K1_RAW: EIP-2098 recovery on `d` equal to the 20-byte key.

For kind 4, SECP256K1_EIP712, `d` is the hash of the readable struct of the operation (`GlauxBirth`,
`GlauxConfig` or a vote struct, see `digest`), and the recovery runs on
`eip712_typed_digest(account, d)`: the domain of `account` is applied here, never by the caller.
`digest.signed_word` and `digest.Ballot.signed_word` select the word of a kind. No struct wraps an account
digest, so a signature over the former blind envelope `GlauxAuthorize(bytes32 digest)` verifies nowhere.

Each kind rejects a final curve hash congruent to zero modulo that curve's order before calling its backend.
Malformed keys, points, scalars and lengths answer False (the account raises
BadAuth); wrong Python types raise TypeError.
"""

from . import consts, digest, k1, p256, webauthn
from .encoding import CurveSig
from .errors import require_bytes, require_int


def _webauthn_message(d: bytes, sig: CurveSig) -> bytes | None:
    """The P-256 message of a kind-2 signature, or None when its fields break the WebAuthn rules."""
    authenticator = sig.authenticator_data
    if not consts.MIN_AD_LEN <= len(authenticator) <= consts.MAX_AD_LEN:
        return None
    if len(sig.client_data_fields) > consts.MAX_CF_LEN:
        return None
    flags = authenticator[consts.WEBAUTHN_FLAGS_OFFSET]
    if flags & consts.WEBAUTHN_REQUIRED_FLAGS != consts.WEBAUTHN_REQUIRED_FLAGS:
        return None
    return webauthn.webauthn_message_hash(authenticator, webauthn.client_data_json(d, sig.client_data_fields))


def verify(kind: int, key: bytes, d: bytes, sig: CurveSig, account: bytes) -> bool:
    """True when `sig` is a valid kind-`kind` signature of `key` over the word `d` of `account`.

    `d` is the account digest for kinds 1 to 3 and the readable EIP-712 struct hash for kind 4.
    """
    require_int("kind", kind)
    require_bytes("key", key)
    require_bytes("d", d, consts.WORD_LENGTH)
    require_bytes("account", account, consts.ADDRESS_LENGTH)
    if type(sig) is not CurveSig:
        raise TypeError(f"sig must be a CurveSig, not {type(sig).__name__}")
    if kind not in consts.KINDS or sig.kind != kind:
        return False
    if kind != consts.KIND_P256_WEBAUTHN and (sig.authenticator_data or sig.client_data_fields):
        return False
    if kind == consts.KIND_P256_RAW:
        return int.from_bytes(d, "big") not in (0, p256.N) and p256.verify(key, d, sig.word0, sig.word1)
    if kind == consts.KIND_P256_WEBAUTHN:
        message = _webauthn_message(d, sig)
        return (
            message is not None
            and int.from_bytes(message, "big") not in (0, p256.N)
            and p256.verify(key, message, sig.word0, sig.word1)
        )
    if kind == consts.KIND_SECP256K1_RAW:
        return int.from_bytes(d, "big") not in (0, k1.N) and k1.verify(key, d, sig.word0, sig.word1)
    message = digest.eip712_typed_digest(account, d)
    return int.from_bytes(message, "big") not in (0, k1.N) and k1.verify(key, message, sig.word0, sig.word1)
