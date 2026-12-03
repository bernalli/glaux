"""Enforce public-tree licence policy on the blobs in Git's index."""

import io
import json
import os
import re
import subprocess
import sys

# Approvals apply to these exact blobs. The tree has no Unlicense source file.
EXCEPTIONS = {
    f"test/vectors/acvp/{name}": (oid, "NIST public-domain ACVP vectors and provenance")
    for name, oid in {
        "MANIFEST.json": "e7d17d527fb46ef3d93f4264507259cc9e291faa",
        "README.md": "3d606e81dd7c6cae4c6968ed695fc21d4a7a3150",
        "keygen-tg01.json": "84b4c4d3fc1daed77e6e3bfe4e61bdf5a229ba59",  # gitleaks:allow
        "siggen-tg19.json": "8c623968b3a32199992bae7884828190eb72e366",
        "siggen-tg20.json": "e90746add4d458130a8b83f248f312db079264cf",
        "siggen-tg31.json": "500278cafc897b1da2098912e461a2c726e7029c",
        "siggen-tg55.json": "1e94f61dd36734d2aec7652abde5a81737cdcf04",
        "siggen-tg56.json": "a475bb0a76772884767874bdfc96a9433182c622",
        "siggen-tg67.json": "32331e50c7224378d35487bf02fbf8f140a25807",
        "sigver-tg19.json": "635732c62257e304aef4ff12211dcd3ec4bfb014",
        "sigver-tg20.json": "9c235b60ae010557d12f7762dd9599ef1b2b5e79",
        "sigver-tg31.json": "4c052a55f2b2cd987ca37fe814e26e82d7cde13c",
    }.items()
}

# Ignore quoted string literals in source files while still scanning comments
# that follow quoted code on the same line (e.g. Solidity imports).
SPDX = "SPDX-License-Identifier"
COMMENT = r"(?:(?://+|/\*+|\*+|#+|--|;|%|<!--)[ \t]*)?"
TOKEN = re.compile(
    r'"""[\s\S]*?"""'
    r"|'''[\s\S]*?'''"
    r'|"(?:\\.|[^"\\\r\n])*"'
    r"|'(?:\\.|[^'\\\r\n])*'"
    r"|`(?:\\.|[^`\\\r\n])*`"
    r"|(?P<comment>//[^\r\n]*|/\*[\s\S]*?\*/|#[^\r\n]*)",
)
SPDX_DIRECTIVE = re.compile(rf"\b{SPDX}[ \t]*:[ \t\r\n*]*([^\r\n*]*)", re.IGNORECASE)
BARE_DECLARATION = re.compile(
    rf"^[ \t]*(?:(?:--|;|%|<!--)[ \t]*)?{SPDX}[ \t]*:[ \t]*([^\r\n]*)",
    re.IGNORECASE | re.MULTILINE,
)
MANIFEST_EXTENSIONS = (".toml", ".yaml", ".yml", ".cfg", ".ini")
MANIFEST_DECLARATION = re.compile(
    r"^[ \t]*license(?:[_-]expression)?[ \t]*[:=][ \t]*([^\r\n#]*)",
    re.IGNORECASE | re.MULTILINE,
)
JSON_DECLARATION = re.compile(
    rf'(?:{SPDX}[ \t]*:[ \t]*|"license(?:Expression|Declared|Concluded)?"\s*:\s*")([^"\\\r\n]*)',
    re.IGNORECASE,
)
JSON_LICENSE_KEYS = {"license", "licenseexpression", "licensedeclared", "licenseconcluded", "spdx"}
FORBIDDEN_ID = re.compile(r"(?<![\w.-])[AL]?GPL(?:[-_]?v?[0-9][\w.+-]*)?(?![\w.-])", re.IGNORECASE)
ALLOWED_LICENSES = frozenset({"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC"})
EXPRESSION_TOKEN = re.compile(r"[()]|[^\s()]+")
GAP = r"[ \t\r\n*/#-]+"
GPL_NAME = rf"GNU{GAP}(?:(?:AFFERO|LESSER|LIBRARY){GAP})?GENERAL{GAP}PUBLIC{GAP}LICENSE\b"
LICENSE_TEXT = re.compile(
    rf"^[ \t]*{COMMENT}(?:the{GAP})?{GPL_NAME}"
    rf"|\b(?:under{GAP}the{GAP}terms{GAP}of|(?:licensed|distributed|released|published|available){GAP}under)"
    rf"{GAP}(?:the{GAP})?{GPL_NAME}",
    re.IGNORECASE | re.MULTILINE,
)
UNLICENSE_TEXT = re.compile(
    rf"\bthis{GAP}is{GAP}free{GAP}and{GAP}unencumbered{GAP}software{GAP}released"
    rf"{GAP}into{GAP}the{GAP}public{GAP}domain\b",
    re.IGNORECASE,
)


def _check_expression(expression: str, *, approved: bool) -> str | None:
    """Accept only known identifiers connected by balanced SPDX expressions."""
    expression = expression.strip().removesuffix("-->").rstrip()
    if approved and expression == "Unlicense":
        return None
    gpl = FORBIDDEN_ID.search(expression)
    if gpl:
        return f"forbidden SPDX identifier {gpl[0]}"

    depth = 0
    needs_operand = True
    for token in EXPRESSION_TOKEN.findall(expression):
        if token in ALLOWED_LICENSES and needs_operand:
            needs_operand = False
        elif token in {"AND", "OR"} and not needs_operand:
            needs_operand = True
        elif token == "(" and needs_operand:
            depth += 1
        elif token == ")" and not needs_operand and depth > 0:
            depth -= 1
        elif token not in ALLOWED_LICENSES and token not in {"AND", "OR", "(", ")"}:
            return f"SPDX identifier outside allowlist {token!r}"
        else:
            return f"invalid SPDX expression {expression!r}"
    if needs_operand or depth:
        return f"invalid SPDX expression {expression!r}"
    return None


def _decode_blob(data: bytes) -> str:
    """Decode the BOM before checking textual licence evidence."""
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        encoding = "utf-32"
    elif data.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding = "utf-16"
    else:
        encoding = "utf-8-sig"
    return data.decode(encoding, errors="replace")


def _scan_json_object(obj: object, *, approved: bool) -> str | None:
    """Check decoded licence metadata and source embedded in JSON strings."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(key, str) and key.lower() in JSON_LICENSE_KEYS:
                candidate = value if isinstance(value, str) else value.get("type") if isinstance(value, dict) else None
                if isinstance(candidate, str):
                    reason = _check_expression(candidate, approved=approved)
                    if reason:
                        return reason
            reason = _scan_json_object(value, approved=approved)
            if reason:
                return reason
    elif isinstance(obj, list):
        for item in obj:
            reason = _scan_json_object(item, approved=approved)
            if reason:
                return reason
    elif isinstance(obj, str):
        for directive in SPDX_DIRECTIVE.finditer(obj):
            reason = _check_expression(directive[1], approved=approved)
            if reason:
                return reason
        if LICENSE_TEXT.search(obj):
            return "GPL-family licence text"
        if not approved and UNLICENSE_TEXT.search(obj):
            return "Unlicense text outside a pinned exception"
    return None


def _clean_manifest_value(raw: str) -> str:
    """Strip matched surrounding TOML/YAML quotes from a manifest licence value."""
    value = raw.strip()
    for quote in ('"""', "'''", '"', "'"):
        if len(value) >= 2 * len(quote) and value.startswith(quote) and value.endswith(quote):
            return value[len(quote) : -len(quote)]
    return value


def violation(path: str, data: bytes, *, approved: bool = False) -> str | None:
    """Return the matched SPDX identifier or licence-text category, if any."""
    text = _decode_blob(data)
    lower_path = path.lower()
    if lower_path.endswith(".json"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            for declaration in JSON_DECLARATION.finditer(text):
                reason = _check_expression(declaration[1], approved=approved)
                if reason:
                    return reason
        else:
            reason = _scan_json_object(parsed, approved=approved)
            if reason:
                return reason
    else:
        for token in TOKEN.finditer(text):
            comment = token.group("comment")
            if comment:
                for directive in SPDX_DIRECTIVE.finditer(comment):
                    reason = _check_expression(directive[1], approved=approved)
                    if reason:
                        return reason
        for declaration in BARE_DECLARATION.finditer(text):
            reason = _check_expression(declaration[1], approved=approved)
            if reason:
                return reason
        if lower_path.endswith(MANIFEST_EXTENSIONS):
            for declaration in MANIFEST_DECLARATION.finditer(text):
                reason = _check_expression(_clean_manifest_value(declaration[1]), approved=approved)
                if reason:
                    return reason
    if LICENSE_TEXT.search(text):
        return "GPL-family licence text"
    if not approved and UNLICENSE_TEXT.search(text):
        return "Unlicense text outside a pinned exception"
    return None


VALID_BLOB_MODES = {b"100644", b"100755", b"120000"}


def scan_index() -> int:
    """Inspect indexed blobs without following symlinks or reading untracked files."""
    root = os.fsdecode(subprocess.check_output(["git", "rev-parse", "--show-toplevel"]).rstrip(b"\r\n"))
    if not root:
        raise ValueError("could not determine git repository root")
    index = subprocess.check_output(["git", "-C", root, "ls-files", "--stage", "-z"])
    if not index:
        raise ValueError("git index is empty; nothing to check")
    if not index.endswith(b"\0"):
        raise ValueError("truncated git ls-files output")
    files = []
    exceptions = 0
    for entry in index.split(b"\0")[:-1]:
        parts = entry.split(b"\t", 1)
        if len(parts) != 2:
            raise ValueError(f"malformed index entry {entry!r}")
        metadata, raw_path = parts
        meta_fields = metadata.split()
        if len(meta_fields) != 3:
            raise ValueError(f"malformed index metadata for {raw_path!r}")
        mode, oid, stage = meta_fields
        path = os.fsdecode(raw_path)
        if stage != b"0" or mode not in VALID_BLOB_MODES:
            raise ValueError(f"cannot check unresolved index entry or non-blob {path!r}")
        approved = path in EXCEPTIONS and oid.decode("ascii") == EXCEPTIONS[path][0]
        exceptions += approved
        files.append((path, oid, approved))

    batch = b"".join(oid + b"\n" for _, oid, _ in files)
    response = subprocess.run(
        ["git", "-C", root, "cat-file", "--batch"], input=batch, stdout=subprocess.PIPE, check=True
    )
    blobs = io.BytesIO(response.stdout)
    failed = False
    for path, oid, approved in files:
        fields = blobs.readline().split()
        if len(fields) != 3 or fields[:2] != [oid, b"blob"]:
            raise ValueError(f"could not read indexed blob for {path!r}")
        size = int(fields[2])
        if size < 0:
            raise ValueError(f"negative blob size for {path!r}")
        data = blobs.read(size)
        if len(data) != size or blobs.read(1) != b"\n":
            raise ValueError(f"truncated indexed blob for {path!r}")
        reason = violation(path, data, approved=approved)
        if not reason and path in EXCEPTIONS and not approved:
            actual_oid = oid.decode("ascii")
            reason = f"blob OID {actual_oid} does not match pinned exception {EXCEPTIONS[path][0]}"
        if reason:
            print(f"{path!r}: {reason}")
            failed = True
    if blobs.read(1) != b"":
        raise ValueError("unexpected trailing data from git cat-file --batch")

    if failed:
        return 1
    print(f"check_public_licences: OK {len(files)} files ({exceptions} approved exceptions)")
    return 0


def main() -> int:
    """Check the whole repository and report operational errors."""
    try:
        return scan_index()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"check_public_licences: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
