"""Helpers shared by the tests of the SLH-DSA vector trees."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from scripts.slh import slh_vectors as fmt
from scripts.slh.slh_vectors import SlhVectorError

ROOT = Path(__file__).resolve().parents[2]
ACVP_ROOT = ROOT / fmt.VECTORS_REL / fmt.ACVP_DIR
DIFF_ROOT = ROOT / fmt.VECTORS_REL / fmt.DIFF_DIR

JsonPath = tuple[str | int, ...]


def reject(function: Callable[[], Any], code: str, pointer: str | None = None) -> SlhVectorError:
    """Require exactly the error `code` (and the pointer, when given), never another exception."""
    with pytest.raises(SlhVectorError) as caught:
        function()
    assert caught.value.code == code, f"expected {code}, got {caught.value}"
    if pointer is not None:
        assert caught.value.pointer == pointer, f"expected pointer {pointer!r}, got {caught.value}"
    return caught.value


def acvp_files() -> dict[str, bytes]:
    """The committed ACVP tree."""
    return fmt.read_tree(ACVP_ROOT)


def diff_files() -> dict[str, bytes]:
    """The committed differential tree."""
    return fmt.read_tree(DIFF_ROOT)


def load(raw: bytes) -> Any:
    """A committed document as plain JSON values (the files are valid; see the positive controls)."""
    return json.loads(raw)


def get(document: Any, path: JsonPath) -> Any:
    """The value at a JSON path."""
    node = document
    for part in path:
        node = node[part]
    return node


def mutate(document: Any, path: JsonPath, value: Any) -> Any:
    """A deep copy of `document` with the value at `path` replaced."""
    changed = copy.deepcopy(document)
    get(changed, path[:-1])[path[-1]] = value
    return changed


def remove(document: Any, path: JsonPath) -> Any:
    """A deep copy of `document` without the field at `path`."""
    changed = copy.deepcopy(document)
    del get(changed, path[:-1])[path[-1]]
    return changed


def add_field(document: Any, path: JsonPath, name: str, value: Any) -> Any:
    """A deep copy of `document` with a field appended to the object at `path`."""
    changed = copy.deepcopy(document)
    get(changed, path)[name] = value
    return changed


def canonical(document: Any) -> bytes:
    """Canonical bytes of a document."""
    return fmt.dump(document)


def with_duplicate(document: Any, path: JsonPath, key: str) -> bytes:
    """Canonical bytes of `document` where the object at `path` repeats its field `key` at its end."""
    target = get(document, path)
    sentinel = "@@duplicate@@"
    inner = json.dumps(target, ensure_ascii=True)
    repeated = inner[:-1] + ", " + json.dumps(key) + ": " + json.dumps(target[key]) + "}"
    if not path:
        return (repeated + "\n").encode("ascii")
    text = json.dumps(mutate(document, path, sentinel), indent=2, ensure_ascii=True)
    return (text.replace(json.dumps(sentinel), repeated, 1) + "\n").encode("ascii")


def with_token(document: Any, path: JsonPath, token: str) -> bytes:
    """Canonical bytes of `document` with the value at `path` replaced by a raw JSON token."""
    sentinel = "@@token@@"
    text = json.dumps(mutate(document, path, sentinel), indent=2, ensure_ascii=True)
    return (text.replace(json.dumps(sentinel), token, 1) + "\n").encode("ascii")
