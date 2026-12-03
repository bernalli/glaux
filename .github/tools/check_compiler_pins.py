"""Check the SOL-2026-7 compiler pins in the Foundry settings, pinned sources and CI workflow.

The yulOptimizer advisory requires 0.8.28 without via IR. Only the pinned
P-256 verifier unit and its three import anchors use 0.8.21 via IR.
Other compiler versions are forbidden.
"""

import os
import re
import stat
import sys
import tomllib
from hashlib import sha256
from pathlib import Path

CONFIGS = (Path("foundry.toml"), Path("foundry.osaka.toml"))
WORKFLOW = Path(".github/workflows/ci.yml")
ORACLE_DIR = Path("lib/p256-verifier/src")
ORACLE_SHA256 = {
    ORACLE_DIR / "P256.sol": "61a70eab3662d1900543e2ab0beaab71f8cf8b09014248d022671454dc83c622",
    ORACLE_DIR / "P256Verifier.sol": "c41fdba04fd32da215386b980456ab17d570226f9d63160e701e1027db9f8040",
    ORACLE_DIR / "WebAuthn.sol": "969a5167b00459cf0bb235d0c24deed6fa2d9fa75b5de24f19a9f38ae5261653",  # gitleaks:allow
    ORACLE_DIR / "utils/Base64URL.sol": "2e5c39f0aeca90423050f6866da5e4c32e29f5fb5569eb936b33e42ac12af003",
}
ANCHOR_SHA256: dict[Path, str] = {
    Path("test/base/P256Anchor.sol"): "99768649a969e6cb913cdadb35ee780d5c0c1f1f04690918a72d568aa8f5a0ed",
    Path("test/harness/P256Build.sol"): "cd8de8ce929c1d316d8288a5267035716337990c6f37119fd73fdba24c686c45",
    Path("test/spend/P256VerifierBuild.sol"): "1413be9383126dabd3dc925bcf98609b18a1d3aa80cba4e52b629138ae7b2f31",
}
PINNED_SHA256: dict[Path, str] = {**ORACLE_SHA256, **ANCHOR_SHA256}
ORACLE_UNIT_SOURCES: frozenset[str] = frozenset(p.as_posix() for p in (ORACLE_DIR / "P256Verifier.sol", *ANCHOR_SHA256))
ORACLE_LONG_VERSION = "0.8.21+commit.d9974bed"
SOURCE_LONG_VERSION = "0.8.28+commit.7893614a"
SOURCE_PLAIN_VERSION = "0.8.28"
EXPECTED_REMAPPINGS: tuple[str, ...] = (
    "forge-std/=lib/forge-std/src/",
    "account-abstraction/=lib/account-abstraction/contracts/",
    "p256-verifier/=lib/p256-verifier/src/",
    "@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/",
)
SOLC_BUILDS = f"{ORACLE_LONG_VERSION} {SOURCE_LONG_VERSION}"
SOLC_URL = "https://binaries.soliditylang.org/linux-amd64/solc-linux-amd64-v$build"
SOLC_LINUX_SHA256: tuple[str, str] = (
    "f2857a898be15c69e8de5598dcd3f3e169e94964a0ce9a0bbb1b111f145a81df  solc-0.8.21",
    "9a0fb7e0db2c0641dbae1c5cc645dc686820c83af516226abb1c0a2f76636f25  solc-0.8.28",
)
WORKFLOW_OVERRIDES = (
    "--build-info-path",
    "FOUNDRY_BUILD_INFO_PATH",
    "FOUNDRY_OUT",
    "DAPP_OUT",
    "--via-ir",
    "--use",
    "--profile",
    "--root",
    "FOUNDRY_VIA_IR",
    "FOUNDRY_SOLC",
    "FOUNDRY_CONFIG",
    "FOUNDRY_COMPILATION_RESTRICTIONS",
    "FOUNDRY_ADDITIONAL_COMPILER_PROFILES",
    "FOUNDRY_PROFILE",
    "FOUNDRY_ROOT",
    "DAPP_SOLC_VERSION",
    "GITHUB_ENV",
)
OSAKA_LINE = re.compile(
    r"^(?P<prefix>[ \t]*(?:(?:-[ \t]+)?run:[ \t]+)?(?:[A-Za-z_][A-Za-z0-9_]*=[^\s;&|`$()<>'\"\\]+[ \t]+)*)"
    r"FOUNDRY_CONFIG=foundry\.osaka\.toml"
    r"(?=[ \t]+forge[ \t]+(?:build|test)(?:[ \t]|$))"
)
PROFILES_KEY = "additional_compiler_profiles"
RESTRICTIONS_KEY = "compilation_restrictions"
APPROVED_DIRS = {"src": "src", "script": "script"}
PIN_KEYS = ("via_ir", PROFILES_KEY, RESTRICTIONS_KEY, "solc", "solc_version", "auto_detect_solc", "src", "script")
PIN_KEYS += ("out", "ast", "build_info")
CANONICAL_KEYS: dict[str, str | None] = {
    "buildinfopath": "build_info_path",
    "buildinfo": "build_info",
    "out": "out",
    "ast": "ast",
    "viair": "via_ir",
    "solc": "solc",
    "solcversion": "solc_version",
    "autodetectsolc": "auto_detect_solc",
    "noautodetect": None,
    "additionalcompilerprofiles": PROFILES_KEY,
    "compilationrestrictions": RESTRICTIONS_KEY,
    "src": "src",
    "script": "script",
}

# SOL-2026-7 (yulOptimizer): 0.8.28 never via IR; only the pinned 0.8.21 P-256 unit.
SOURCE_PATHS = "{src,script}/**"
SOURCE_VERSION = "=0.8.28"
ORACLE_VERSION = "0.8.21"
ORACLE_IR_PROFILE = {"name": "via-ir", "via_ir": True}
SOURCE_RESTRICTION = {"paths": SOURCE_PATHS, "version": SOURCE_VERSION}
ORACLE_IR_RESTRICTION = {"paths": "lib/p256-verifier/src/**", "via_ir": True}
SOLIDITY_COMMENTS_AND_STRINGS = re.compile(
    r"""/\*[\s\S]*?\*/|//[^\r\n]*|"(?:\\(?:\r\n|[\s\S])|[^"\\])*"|'(?:\\(?:\r\n|[\s\S])|[^'\\])*' """,
    re.X,
)
SOLIDITY_PRAGMA = re.compile(r"\bpragma\s+solidity\s+([^;]*);")


def check_version_overrides(settings: dict[str, object], location: str) -> None:
    """Keep compiler selection based on the source restrictions and pragma."""
    for key in settings:
        normalized = re.sub(r"[-_]", "", key).lower()
        if normalized in CANONICAL_KEYS and CANONICAL_KEYS[normalized] != key:
            raise ValueError(f"{location}{key} is a non-canonical or disallowed compiler pin key")
    for key in ("solc", "solc_version"):
        if key in settings:
            raise ValueError(f"{location}{key} overrides the approved two-compiler selection")
    if settings.get("auto_detect_solc", True) is not True:
        raise ValueError(f"{location}auto_detect_solc must stay enabled")


def via_ir(settings: dict[str, object], location: str) -> bool:
    """Read an optional TOML Boolean without coercion."""
    value = settings.get("via_ir", False)
    if not isinstance(value, bool):
        raise ValueError(f"{location}via_ir must be a Boolean")
    return value


def tables(settings: dict[str, object], key: str, location: str) -> list[dict[str, object]]:
    """Read the array-of-tables shape used for compiler overrides."""
    value = settings.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError(f"{location}{key} must be an array of tables")
    return value


def check_scope(settings: dict[str, object], location: str, *, require_source_pin: bool) -> None:
    """Validate settings declared at the top level or in one named profile."""
    check_version_overrides(settings, location)
    if "build_info_path" in settings:
        raise ValueError(f"{location}build_info_path is disallowed")
    if settings.get("out", "out") != "out":
        raise ValueError(f"{location}out must remain 'out'")
    for key in ("ast", "build_info"):
        if settings.get(key, True) is not True:
            raise ValueError(f"{location}{key} must be true")
    for key, expected in APPROVED_DIRS.items():
        if key in settings and settings[key] != expected:
            raise ValueError(f"{location}{key} must remain {expected!r} so {SOURCE_PATHS!r} covers all sources")
    if via_ir(settings, location):
        raise ValueError(f"{location}via_ir must stay disabled at profile level")

    profiles = tables(settings, PROFILES_KEY, location)
    for index, profile in enumerate(profiles):
        entry = f"{location}{PROFILES_KEY}[{index}]."
        check_version_overrides(profile, entry)
        via_ir(profile, entry)
        if profile != ORACLE_IR_PROFILE:
            raise ValueError(f"{entry.rstrip('.')} must match the approved 'via-ir' profile")
    if len(profiles) > 1:
        raise ValueError(f"{location}{PROFILES_KEY} repeats the approved 'via-ir' profile")

    restrictions = tables(settings, RESTRICTIONS_KEY, location)
    source_pins = 0
    oracle_pins = 0
    for index, restriction in enumerate(restrictions):
        entry = f"{location}{RESTRICTIONS_KEY}[{index}]."
        check_version_overrides(restriction, entry)
        is_via_ir = via_ir(restriction, entry)
        if restriction == SOURCE_RESTRICTION:
            source_pins += 1
        elif restriction == ORACLE_IR_RESTRICTION:
            oracle_pins += 1
        elif is_via_ir:
            raise ValueError(f"{entry}via_ir is allowed only on {ORACLE_IR_RESTRICTION['paths']!r}")
        else:
            raise ValueError(f"{entry.rstrip('.')} is outside the approved compiler restrictions")
    if oracle_pins > 1:
        raise ValueError(f"{location}{RESTRICTIONS_KEY} repeats the approved P-256 restriction")
    if (require_source_pin or RESTRICTIONS_KEY in settings) and source_pins != 1:
        raise ValueError(f"{location}{RESTRICTIONS_KEY} must pin {SOURCE_PATHS!r} to {SOURCE_VERSION!r} exactly once")
    if (require_source_pin or RESTRICTIONS_KEY in settings) and not oracle_pins:
        raise ValueError(f"{location}{RESTRICTIONS_KEY} must include the approved P-256 restriction")
    if (require_source_pin or PROFILES_KEY in settings) and not profiles:
        raise ValueError(f"{location}{PROFILES_KEY} must include the approved 'via-ir' profile")


def read_pins(path: Path) -> dict[str, object]:
    """Validate a Foundry file and collect the settings that must agree."""
    try:
        with path.open("rb") as handle:
            config = tomllib.load(handle)
    except OSError as error:
        raise ValueError(f"{path}: cannot read compiler configuration: {error}") from error
    except (tomllib.TOMLDecodeError, UnicodeError) as error:
        raise ValueError(f"{path}: invalid TOML: {error}") from error

    profiles = config.get("profile")
    if not isinstance(profiles, dict) or "default" not in profiles:
        raise ValueError(f"{path}: profile.default.{RESTRICTIONS_KEY} is required")

    pins = {}
    scopes = {"": config, **{f"profile.{name}.": settings for name, settings in profiles.items()}}
    for prefix, settings in scopes.items():
        if not isinstance(settings, dict):
            raise ValueError(f"{path}: {prefix.rstrip('.')} must be a table")
        check_scope(settings, f"{path}: {prefix}", require_source_pin=prefix == "profile.default.")
        pins.update({prefix + key: settings[key] for key in PIN_KEYS if key in settings})
    return pins


def check_oracle_sources() -> None:
    """Check the allowed via-IR paths, exact Solidity pragmas, and SHA-256 pins."""
    for ancestor in (Path("lib"), Path("lib/p256-verifier"), ORACLE_DIR):
        if ancestor.is_symlink():
            raise ValueError(f"{ancestor}: symlinks are not allowed in the approved via-IR path")

    sol_files: set[Path] = set()
    stack = [ORACLE_DIR]
    while stack:
        directory = stack.pop()
        try:
            entries = sorted(directory.iterdir())
        except OSError as error:
            raise ValueError(f"{directory}: cannot read approved via-IR directory: {error}") from error
        for entry in entries:
            if entry.is_symlink():
                raise ValueError(f"{entry}: symlinks are not allowed under {ORACLE_DIR}")
            if entry.is_dir():
                stack.append(entry)
            elif entry.suffix.lower() == ".sol":
                sol_files.add(entry)
    if extra := sorted(sol_files.difference(ORACLE_SHA256)):
        found = ", ".join(str(path) for path in extra)
        raise ValueError(f"{ORACLE_DIR}: only the approved sources are allowed under the via-IR glob (extra: {found})")

    for path, expected_digest in sorted(ORACLE_SHA256.items()):
        try:
            data = path.read_bytes()
            source = data.decode("utf-8")
        except (OSError, UnicodeError) as error:
            raise ValueError(f"{path}: cannot read pragma solidity: {error}") from error
        pragmas = SOLIDITY_PRAGMA.findall(SOLIDITY_COMMENTS_AND_STRINGS.sub(" ", source))
        if len(pragmas) != 1 or re.fullmatch(rf"(?:=\s*)?{re.escape(ORACLE_VERSION)}", pragmas[0].strip()) is None:
            raise ValueError(f"{path}: pragma solidity must pin exactly {ORACLE_VERSION}")
        if sha256(data).hexdigest() != expected_digest:
            raise ValueError(f"{path}: SHA-256 does not match the approved oracle source")


def check_anchor_sources() -> None:
    """Verify every import anchor before trusting its compiler exception."""
    for path, digest in ANCHOR_SHA256.items():
        try:
            for parent in path.parents:
                if not stat.S_ISDIR(parent.lstat().st_mode):
                    raise ValueError(f"{parent}: expected directory without symlinks")
            if not stat.S_ISREG(path.lstat().st_mode):
                raise ValueError(f"{path}: expected regular file")
            if sha256(path.read_bytes()).hexdigest() != digest:
                raise ValueError(f"{path}: SHA-256 does not match the approved anchor source")
        except OSError as error:
            raise ValueError(f"{path}: cannot read: {error}") from error


def check_test_pragmas() -> int:
    """Count exact compiler pragmas outside the pinned import anchors."""
    anchors = {p.as_posix() for p in ANCHOR_SHA256}
    folded = {p.casefold() for p in anchors}
    count = 0

    def fail(error: OSError) -> None:
        raise ValueError(f"cannot read: {error}") from error

    for root in (Path("test"), Path("script")):
        if root == Path("script") and not os.path.lexists(root):
            continue
        try:
            if not stat.S_ISDIR(root.lstat().st_mode):
                raise ValueError(f"{root}: expected directory without symlinks")
            for base, dirs, files in os.walk(root, followlinks=False, onerror=fail):
                for name in dirs + files:
                    path = Path(base, name)
                    mode = path.lstat().st_mode
                    if stat.S_ISLNK(mode):
                        raise ValueError(f"{path}: symlinks are forbidden")
                    if name in dirs or path.suffix.lower() != ".sol":
                        continue
                    key = path.as_posix()
                    if key in anchors:
                        continue
                    if key.casefold() in folded:
                        raise ValueError(f"{path}: anchor alias")
                    if not stat.S_ISREG(mode):
                        raise ValueError(f"{path}: expected regular file")
                    code = SOLIDITY_COMMENTS_AND_STRINGS.sub(" ", path.read_text(encoding="utf-8"))
                    pragmas = SOLIDITY_PRAGMA.findall(code)
                    if len(pragmas) != 1 or not re.fullmatch(r"=\s*0\.8\.28", pragmas[0].strip()):
                        raise ValueError(f"{path}: pragma solidity must pin exactly =0.8.28")
                    count += 1
        except OSError as error:
            fail(error)
    return count


def check_ci_workflow() -> None:
    """Catch accidental textual overrides outside the exact Osaka shell assignment."""
    try:
        workflow = WORKFLOW.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise ValueError(f"{WORKFLOW}: cannot read CI workflow: {error}") from error

    # CI selects Osaka only as a command-scoped shell prefix directly before forge build/test.
    # YAML env/with keys, export, GITHUB_ENV, and case variants remain subject to the check.
    # This is a regression guardrail. The post-build gate checks the actual compiler input.
    for lineno, line in enumerate(workflow.splitlines(), start=1):
        remainder = OSAKA_LINE.sub(r"\g<prefix>", line, count=1)
        lowered = remainder.lower()
        for override in WORKFLOW_OVERRIDES:
            if override.lower() in lowered:
                raise ValueError(f"{WORKFLOW}:{lineno}: disallowed compiler override {override!r}")

    lines = [line.strip() for line in workflow.splitlines()]
    required = (f"for build in {SOLC_BUILDS}; do", *SOLC_LINUX_SHA256)
    if workflow.count(SOLC_URL) != 1 or any(lines.count(line) != 1 for line in required):
        raise ValueError(f"{WORKFLOW}: solc download pin mismatch")


def main() -> int:
    """Check the compiler inputs and print the file and key for any failure."""
    try:
        default, osaka = (read_pins(path) for path in CONFIGS)
        for key in sorted(default.keys() | osaka.keys()):
            if default.get(key) != osaka.get(key):
                raise ValueError(f"{CONFIGS[0]} and {CONFIGS[1]}: {key} differs between profiles")
        check_oracle_sources()
        check_anchor_sources()
        count = check_test_pragmas()
        check_ci_workflow()
    except ValueError as error:
        print(f"check_compiler_pins: {error}", file=sys.stderr)
        return 1
    print(
        f"check_compiler_pins: OK SOL-2026-7 {CONFIGS[0]}, {CONFIGS[1]}, "
        f"{len(ORACLE_SHA256)} oracle sources, {len(ANCHOR_SHA256)} anchors, {count} test pragmas, and {WORKFLOW}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
