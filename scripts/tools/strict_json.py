"""Strict JSON decoding: duplicate keys and non-finite constants are errors.

The standard decoder keeps the last of two equal keys and accepts `NaN`,
`Infinity` and `-Infinity`. Both would let two readers of the same file see
different documents, so the tools reject them at every nesting level.
"""

import json
from typing import Any, NoReturn


class StrictJsonError(ValueError):
    """Base class of the strict-decoding errors."""


class DuplicateKeyError(StrictJsonError):
    """An object repeats a key."""

    def __init__(self, key: str) -> None:
        """Record the repeated key."""
        super().__init__(f"duplicate key {key!r}")
        self.key = key


class InvalidConstantError(StrictJsonError):
    """The text uses `NaN`, `Infinity` or `-Infinity`."""

    def __init__(self, token: str) -> None:
        """Record the rejected token as written."""
        super().__init__(f"invalid constant {token!r}")
        self.token = token


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build an object, rejecting the first key that occurs twice.

    The decoder calls this hook when an object closes, so nested objects are
    checked before the objects that contain them.
    """
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError(key)
        result[key] = value
    return result


def _reject_constant(token: str) -> NoReturn:
    """Reject a non-finite constant as soon as the decoder meets it."""
    raise InvalidConstantError(token)


def loads(text: str) -> Any:
    """Decode `text` strictly.

    Raises `json.JSONDecodeError` for malformed JSON, `DuplicateKeyError` and
    `InvalidConstantError` for the two strict rules, `ValueError` for values the
    decoder cannot represent (such as integers above the interpreter's digit
    limit) and `RecursionError` for nesting deeper than the interpreter allows.
    """
    return json.loads(text, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
