"""WebAuthn reconstruction of kind 2 (spec §5.2).

The account never parses JSON: it rebuilds the exact bytes

    clientDataJSON = '{"type":"webauthn.get","challenge":"' ‖ base64url(d) ‖ '",' ‖ fields ‖ '}'

with the 43-character unpadded base64url of the 32-byte digest `d`, and the P-256
key signs `sha256(authenticatorData ‖ sha256(clientDataJSON))`.

`sign` is a synthetic authenticator for tests: a fixed rpIdHash (the account never
reads it), the requested flags byte, a zero signCount and zero padding up to the
requested authenticatorData length.
"""

import base64
import hashlib

from . import consts, p256
from .encoding import CurveSig
from .errors import require_bytes, require_int

#: rpIdHash of the synthetic authenticator: sha256 of a reserved test domain.
TEST_RP_ID_HASH = hashlib.sha256(b"example.invalid").digest()
_SIGN_COUNT = bytes(4)
_MIN_SYNTHETIC_AD_LEN = consts.WEBAUTHN_FLAGS_OFFSET + 1
_MAX_SYNTHETIC_AD_LEN = 1024


def client_data_json(d: bytes, fields: bytes) -> bytes:
    """The exact clientDataJSON for digest `d`; ValueError when it would exceed 2,048 bytes."""
    require_bytes("d", d, consts.WORD_LENGTH)
    require_bytes("fields", fields)
    if len(fields) > consts.MAX_CF_LEN:
        raise ValueError(f"clientDataJSON would be {len(fields) + consts.CLIENT_DATA_OVERHEAD} bytes, above 2048")
    challenge = base64.urlsafe_b64encode(d).rstrip(b"=")
    if len(challenge) != consts.CHALLENGE_LENGTH:
        raise RuntimeError("a 32-byte digest must give a 43-character challenge")
    return (
        consts.CLIENT_DATA_PREFIX
        + challenge
        + consts.CLIENT_DATA_SUFFIX_OPEN
        + fields
        + consts.CLIENT_DATA_SUFFIX_CLOSE
    )


def webauthn_message_hash(authenticator_data: bytes, client_data_json_value: bytes) -> bytes:
    """`sha256(authenticatorData ‖ sha256(clientDataJSON))`: the 32-byte value the P-256 check verifies."""
    require_bytes("authenticator_data", authenticator_data)
    require_bytes("client_data_json", client_data_json_value)
    inner = hashlib.sha256(client_data_json_value).digest()
    return hashlib.sha256(authenticator_data + inner).digest()


def authenticator_data(flags: int = consts.WEBAUTHN_REQUIRED_FLAGS, ad_len: int = consts.MIN_AD_LEN) -> bytes:
    """Synthetic authenticatorData: rpIdHash ‖ flags ‖ signCount ‖ zero padding, `ad_len` bytes in total."""
    require_int("flags", flags, 8)
    require_int("ad_len", ad_len)
    if not _MIN_SYNTHETIC_AD_LEN <= ad_len <= _MAX_SYNTHETIC_AD_LEN:
        raise ValueError(f"ad_len must be in [{_MIN_SYNTHETIC_AD_LEN}, {_MAX_SYNTHETIC_AD_LEN}]")
    data = TEST_RP_ID_HASH + bytes([flags]) + _SIGN_COUNT
    return (data + bytes(max(0, ad_len - len(data))))[:ad_len]


def sign(
    sk: bytes, d: bytes, fields: bytes, flags: int = consts.WEBAUTHN_REQUIRED_FLAGS, ad_len: int = consts.MIN_AD_LEN
) -> CurveSig:
    """A kind-2 signature of digest `d` by the P-256 secret `sk`, verified by the P-256 rule before use.

    The flags may deliberately omit UP or UV: the signature stays cryptographically
    valid and only the WebAuthn rule of the validator rejects it.
    """
    authenticator = authenticator_data(flags, ad_len)
    message = webauthn_message_hash(authenticator, client_data_json(d, fields))
    r, s = p256.sign(sk, message)
    if not p256.verify(p256.public_key(sk), message, r, s):
        raise RuntimeError("a fresh WebAuthn signature failed the P-256 rule")
    return CurveSig(consts.KIND_P256_WEBAUTHN, r, s, authenticator, fields)
