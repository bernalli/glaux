"""Closed outcomes of the account and the exceptions of the oracle.

The account reverts with exactly eight custom errors, each without arguments, so
the revert data of an error is its four-byte selector. The two signature
wrappers never revert on a bad signature: ERC-1271 returns `ERC1271_FAIL` and
`validateUserOp` returns `VALIDATION_FAILED`.

Three exceptions are not contract outcomes:

- `OracleModelError`: the input lies outside the modelled domain, or uses a
  feature that is deferred; a comparison that meets it fails;
- `VectorFormatError`: a vector document breaks the strict schema;
- `TypeError` (built in): a caller passed a value of the wrong Python type.
"""

import enum
from typing import Final

from eth_utils import keccak

SELECTOR_LENGTH: Final = 4


class ErrorCode(enum.Enum):
    """The eight custom errors of the account, in their normative order."""

    BAD_STATE = "BadState"
    BAD_ENCODING = "BadEncoding"
    BAD_CONFIG = "BadConfig"
    BAD_AUTH = "BadAuth"
    EXPIRED = "Expired"
    OVERFLOW = "Overflow"
    DUPLICATE = "Duplicate"
    NO_MODULE = "NoModule"

    @property
    def solidity_name(self) -> str:
        """The error name as declared in Solidity, for example `BadEncoding`."""
        return str(self.value)

    @property
    def selector(self) -> bytes:
        """The four-byte selector `keccak256(name + "()")[:4]`, which is also the revert data."""
        return _SELECTORS[self]


_SELECTORS: Final[dict[ErrorCode, bytes]] = {
    code: keccak(text=code.solidity_name + "()")[:SELECTOR_LENGTH] for code in ErrorCode
}


def error_from_returndata(returndata: bytes) -> ErrorCode | None:
    """Return the error whose selector is exactly `returndata`, or None for any other bytes."""
    if not isinstance(returndata, bytes):
        raise TypeError(f"returndata must be bytes, not {type(returndata).__name__}")
    for code, selector in _SELECTORS.items():
        if returndata == selector:
            return code
    return None


#: Return value of `isValidSignature` for a valid signature.
ERC1271_MAGIC: Final = bytes.fromhex("1626ba7e")
#: Return value of `isValidSignature` for every failure (no revert).
ERC1271_FAIL: Final = bytes.fromhex("ffffffff")
#: Validation data returned by `validateUserOp` for every signature failure (no revert).
VALIDATION_FAILED: Final = 1


class GlauxError(Exception):
    """The account reverts with the custom error `code`; its revert data is `code.selector`."""

    def __init__(self, code: ErrorCode, detail: str = "") -> None:
        """Record the error code and an optional human-readable detail."""
        if not isinstance(code, ErrorCode):
            raise TypeError(f"code must be an ErrorCode, not {type(code).__name__}")
        if not isinstance(detail, str):
            raise TypeError(f"detail must be str, not {type(detail).__name__}")
        super().__init__(f"{code.solidity_name}: {detail}" if detail else code.solidity_name)
        self.code = code
        self.detail = detail


class OracleModelError(Exception):
    """The input is outside the modelled domain, or the feature is deferred; never a contract outcome."""


#: The closed set of reasons of `VectorFormatError`.
VECTOR_FORMAT_REASONS: Final = frozenset(
    {
        "INVALID_JSON",
        "DUPLICATE_KEY",
        "NON_FINITE",
        "MISSING_FIELD",
        "EXTRA_FIELD",
        "WRONG_TYPE",
        "BAD_HEX",
        "OUT_OF_RANGE",
        "UNDECLARED_REF",
        "INCONSISTENT",
        "BAD_FORMAT",
    }
)


class VectorFormatError(Exception):
    """A vector document breaks the schema: `reason` from the closed set, `pointer` an RFC 6901 pointer."""

    def __init__(self, reason: str, pointer: str, detail: str = "") -> None:
        """Record the reason, the JSON pointer of the offending location and an optional detail."""
        if not isinstance(reason, str) or not isinstance(pointer, str) or not isinstance(detail, str):
            raise TypeError("reason, pointer and detail must be str")
        if reason not in VECTOR_FORMAT_REASONS:
            raise ValueError(f"unknown vector format reason {reason!r}")
        message = f"{reason} at {pointer!r}"
        super().__init__(f"{message}: {detail}" if detail else message)
        self.reason = reason
        self.pointer = pointer
        self.detail = detail


# ---------------------------------------------------------------------------
# Usage checks shared by the public functions. A value of the wrong Python type
# is a usage error (TypeError); a value of the right type outside the range a
# function is defined on is a usage error too (ValueError). Neither is ever a
# contract outcome: contract outcomes are GlauxError or a boolean verdict.
# ---------------------------------------------------------------------------


def require_bytes(name: str, value: object, length: int | None = None) -> bytes:
    """Return `value` if it is `bytes` (of exactly `length` bytes when given).

    `bytearray`, `memoryview`, `str` and `int` raise TypeError; a wrong length raises ValueError.
    """
    if type(value) is not bytes:
        raise TypeError(f"{name} must be bytes, not {type(value).__name__}")
    if length is not None and len(value) != length:
        raise ValueError(f"{name} must be {length} bytes, got {len(value)}")
    return value


def require_int(name: str, value: object, bits: int | None = None) -> int:
    """Return `value` if it is an `int` (not a `bool`), unsigned and below `2**bits` when `bits` is given."""
    if type(value) is not int:
        raise TypeError(f"{name} must be int, not {type(value).__name__}")
    if bits is not None and not 0 <= value < 1 << bits:
        raise ValueError(f"{name} must be a uint{bits}, got {value}")
    return value
