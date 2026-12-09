"""Exercise the compiler pin gate with synthetic Foundry configurations."""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

CHECK = Path(__file__).with_name("check_compiler_pins.py")
ROOT = CHECK.resolve().parents[2]
DEFAULT = "foundry.toml"
OSAKA = "foundry.osaka.toml"
WORKFLOW = ".github/workflows/ci.yml"
ORACLE = "lib/p256-verifier/src/P256Verifier.sol"
ORACLE_SOURCES = (
    ORACLE,
    "lib/p256-verifier/src/P256.sol",
    "lib/p256-verifier/src/WebAuthn.sol",
    "lib/p256-verifier/src/utils/Base64URL.sol",
)
ANCHORS = (
    "test/base/P256Anchor.sol",
    "test/harness/P256Build.sol",
    "test/spend/P256VerifierBuild.sol",
)
TEST_PRAGMA = "pragma solidity =0.8.28;\n"
HEADER = "[profile.default]\n"
SOURCE_PIN = """[[profile.default.compilation_restrictions]]
paths = "{src,script}/**"
version = "=0.8.28"
"""
ORACLE_PIN = """[[profile.default.compilation_restrictions]]
paths = "lib/p256-verifier/src/**"
via_ir = true
"""
IR_PROFILE = """[[profile.default.additional_compiler_profiles]]
name = "via-ir"
via_ir = true

"""
CONFIG = HEADER + IR_PROFILE + SOURCE_PIN + "\n" + ORACLE_PIN
WORKFLOW_HEADER = "name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
SOLC_BUILDS = "for build in 0.8.21+commit.d9974bed 0.8.28+commit.7893614a; do"
SOLC_URL = "https://binaries.soliditylang.org/linux-amd64/solc-linux-amd64-v$build"
SOLC_SHA_21 = "f2857a898be15c69e8de5598dcd3f3e169e94964a0ce9a0bbb1b111f145a81df  solc-0.8.21"
SOLC_SHA_28 = "9a0fb7e0db2c0641dbae1c5cc645dc686820c83af516226abb1c0a2f76636f25  solc-0.8.28"
SOLC_STEP = (
    "      - name: Install the pinned Solidity compilers\n"
    "        run: |\n"
    f"          {SOLC_BUILDS}\n"
    f'            curl -fsSL "{SOLC_URL}" -o "solc-$build"\n'
    "          done\n"
    "          sha256sum --check <<'EOF'\n"
    f"          {SOLC_SHA_21}\n"
    f"          {SOLC_SHA_28}\n"
    "          EOF\n"
)


def write_workflow(repo: Path, run: str) -> None:
    """Set the fixture CI command after the exact compiler download pins."""
    text = f"{WORKFLOW_HEADER}    steps:\n{SOLC_STEP}      - run: {run}\n"
    (repo / WORKFLOW).write_text(text, encoding="utf-8")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """Set up the approved profiles, oracle sources, anchors, test pragma and download pins."""
    (tmp_path / DEFAULT).write_text(CONFIG, encoding="utf-8")
    osaka = CONFIG.replace(HEADER, HEADER + 'hardfork = "osaka"\nisolate = true\n')
    (tmp_path / OSAKA).write_text(osaka, encoding="utf-8")
    for filename in ORACLE_SOURCES:
        source = tmp_path / filename
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes((ROOT / filename).read_bytes())
    for filename in ANCHORS:
        anchor = tmp_path / filename
        anchor.parent.mkdir(parents=True, exist_ok=True)
        anchor.write_bytes((ROOT / filename).read_bytes())
    (tmp_path / "test/A.t.sol").write_text(TEST_PRAGMA, encoding="utf-8")
    (tmp_path / WORKFLOW).parent.mkdir(parents=True)
    write_workflow(tmp_path, "forge build --offline")
    return tmp_path


def check(repo: Path) -> subprocess.CompletedProcess[str]:
    """Run the CI entry point against a fixture repository."""
    return subprocess.run([sys.executable, str(CHECK)], cwd=repo, capture_output=True, text=True, check=False)


def assert_rejected(repo: Path, filename: str, key: str) -> None:
    """Require both a failing status and a diagnostic tied to the input."""
    result = check(repo)
    assert result.returncode == 1, result.stderr
    assert filename in result.stderr
    assert key in result.stderr


def test_approved_compiler_pins_pass(repo: Path) -> None:
    result = check(repo)
    assert result.returncode == 0, result.stderr
    assert "OK" in result.stdout


@pytest.mark.parametrize(
    "config",
    [
        CONFIG.replace(HEADER, HEADER + "via_ir = true\n"),
        CONFIG + "\n[profile.release]\nvia_ir = true\n",
        "via_ir = true\n" + CONFIG,
    ],
)
def test_rejects_profile_wide_via_ir(repo: Path, config: str) -> None:
    (repo / DEFAULT).write_text(config, encoding="utf-8")
    assert_rejected(repo, DEFAULT, "via_ir")


@pytest.mark.parametrize(
    ("config", "key"),
    [
        (CONFIG.replace('name = "via-ir"', 'name = "new-ir"'), "additional_compiler_profiles"),
        (CONFIG.replace('name = "via-ir"', 'name = "via-ir"\noptimizer_runs = 1'), "additional_compiler_profiles"),
        (CONFIG.replace('paths = "lib/p256-verifier/src/**"', 'paths = "src/**"'), "compilation_restrictions"),
        (
            CONFIG + '\n[[profile.default.additional_compiler_profiles]]\nname = "alt"\nvia_ir = false\n',
            "additional_compiler_profiles",
        ),
        (
            CONFIG + "\n[[profile.default.compilation_restrictions]]\n"
            'paths = "lib/p256-verifier/src/**"\nmin_version = "0.8.28"\n',
            "compilation_restrictions",
        ),
        (
            CONFIG + '\n[[profile.default.compilation_restrictions]]\npaths = "src/**"\nmax_version = "0.8.29"\n',
            "compilation_restrictions",
        ),
        (
            CONFIG.replace('version = "=0.8.28"', 'version = "=0.8.28"\nmin_version = "0.8.29"'),
            "compilation_restrictions",
        ),
        (
            CONFIG.replace('paths = "lib/p256-verifier/src/**"', 'paths = "lib/p256-verifier/**"'),
            "compilation_restrictions",
        ),
        (CONFIG.replace('paths = "lib/p256-verifier/src/**"', 'paths = "lib/**"'), "compilation_restrictions"),
        (CONFIG.replace('paths = "lib/p256-verifier/src/**"', 'paths = "**/src/**"'), "compilation_restrictions"),
        (
            CONFIG.replace('paths = "lib/p256-verifier/src/**"', 'paths = "./lib/p256-verifier/src/**"'),
            "compilation_restrictions",
        ),
        (
            CONFIG.replace('paths = "lib/p256-verifier/src/**"', 'paths = "lib/p256-verifier/../p256-verifier/src/**"'),
            "compilation_restrictions",
        ),
        (
            CONFIG.replace('paths = "lib/p256-verifier/src/**"', 'paths = "LIB/p256-verifier/src/**"'),
            "compilation_restrictions",
        ),
        (
            CONFIG.replace(
                "via_ir = true\n\n[[profile.default.compilation_restrictions]]",
                f"via_ir = true\n\n{IR_PROFILE}[[profile.default.compilation_restrictions]]",
            ),
            "additional_compiler_profiles",
        ),
        (CONFIG + "\n" + ORACLE_PIN, "compilation_restrictions"),
        (
            CONFIG.replace(
                'paths = "lib/p256-verifier/src/**"',
                'paths = "lib/p256-verifier/src/**"\nversion = "=0.8.21"',
            ),
            "compilation_restrictions",
        ),
    ],
)
def test_rejects_changes_to_the_approved_via_ir_exception(repo: Path, config: str, key: str) -> None:
    (repo / DEFAULT).write_text(config, encoding="utf-8")
    assert_rejected(repo, DEFAULT, key)


@pytest.mark.parametrize(
    "config",
    [
        CONFIG.replace("=0.8.28", "^0.8.28"),
        CONFIG.replace("=0.8.28", "=0.8.29"),
        CONFIG.replace("{src,script}/**", "src/**"),
        CONFIG.replace("{src,script}/**", "{src,script,test}/**"),
        CONFIG.replace('version = "=0.8.28"\n', ""),
        CONFIG.replace(SOURCE_PIN, ""),
        CONFIG + "\n" + SOURCE_PIN,
        CONFIG + "\n[profile.release]\ncompilation_restrictions = []\n",
    ],
)
def test_requires_the_exact_production_version_restriction(repo: Path, config: str) -> None:
    (repo / DEFAULT).write_text(config, encoding="utf-8")
    assert_rejected(repo, DEFAULT, "compilation_restrictions")


@pytest.mark.parametrize(
    ("setting", "key"),
    [
        ('solc = "0.8.28"', "solc"),
        ('solc_version = "0.8.29"', "solc_version"),
        ("auto_detect_solc = false", "auto_detect_solc"),
        ('src = "lib/p256-verifier/src"', "src"),
        ('src = "contracts"', "src"),
        ('script = "scripts"', "script"),
        ("src = 123", "src"),
        ("viaIR = true", "viaIR"),
        ("via-ir = true", "via-ir"),
        ('solcVersion = "0.8.28"', "solcVersion"),
        ("no_auto_detect = true", "no_auto_detect"),
    ],
)
def test_rejects_global_compiler_selection_overrides(repo: Path, setting: str, key: str) -> None:
    (repo / OSAKA).write_text(CONFIG.replace(HEADER, f"{HEADER}{setting}\n"), encoding="utf-8")
    assert_rejected(repo, OSAKA, key)


@pytest.mark.parametrize(
    "source",
    [
        "pragma solidity ^0.8.21;\n",
        "pragma solidity 0.8.22;\n",
        "/* pragma solidity 0.8.21; */\npragma solidity 0.8.22;\n",
        'string constant EXAMPLE = "pragma solidity 0.8.21;";\n',
        'string constant A = "x\\\npragma solidity 0.8.21;\n";\npragma solidity 0.8.28;\nstring constant B = "";\n',
        "string constant A = 'x\\\npragma solidity 0.8.21;\n';\npragma solidity 0.8.28;\nstring constant B = '';\n",
        "// pragma solidity 0.8.21;\n",
        "string constant EXAMPLE = 'pragma solidity 0.8.21;';\n",
        "pragma solidity 0.8.21\n",
        "",
        "pragma solidity 0.8.21;\npragma solidity 0.8.28;\n",
    ],
)
def test_requires_an_active_exact_oracle_pragma(repo: Path, source: str) -> None:
    (repo / ORACLE).write_text(source, encoding="utf-8")
    assert_rejected(repo, ORACLE, "pragma solidity")


@pytest.mark.parametrize(
    "extra",
    [
        "lib/p256-verifier/src/MovedContract.sol",
        "lib/p256-verifier/src/sub/Nested.sol",
        "lib/p256-verifier/src/Upper.SOL",
    ],
)
def test_rejects_extra_solidity_files_under_oracle_glob(repo: Path, extra: str) -> None:
    target = repo / extra
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("pragma solidity 0.8.28;\n", encoding="utf-8")
    assert_rejected(repo, "lib/p256-verifier/src", "only")


def test_rejects_symlinks_under_oracle_glob(repo: Path) -> None:
    outside = repo / "src" / "Wallet.sol"
    outside.parent.mkdir(parents=True, exist_ok=True)
    outside.write_text("pragma solidity 0.8.28;\n", encoding="utf-8")
    (repo / "lib/p256-verifier/src/Link.sol").symlink_to(outside)
    assert_rejected(repo, "lib/p256-verifier/src", "symlink")


def test_checks_pragma_of_every_approved_oracle_source(repo: Path) -> None:
    filename = "lib/p256-verifier/src/WebAuthn.sol"
    (repo / filename).write_text("pragma solidity 0.8.28;\n", encoding="utf-8")
    assert_rejected(repo, filename, "pragma solidity")


@pytest.mark.parametrize("filename", ORACLE_SOURCES)
def test_rejects_a_one_byte_oracle_change_with_the_same_pragma(repo: Path, filename: str) -> None:
    source = repo / filename
    original = source.read_bytes()
    altered = original.replace(b"// ", b"//\t", 1)
    assert altered != original
    source.write_bytes(altered)

    assert_rejected(repo, filename, "SHA-256")


@pytest.mark.parametrize("filename", ORACLE_SOURCES)
def test_rejects_oracle_crlf_line_endings(repo: Path, filename: str) -> None:
    source = repo / filename
    original = source.read_bytes()
    altered = original.replace(b"\n", b"\r\n", 1)
    assert altered != original
    source.write_bytes(altered)

    assert_rejected(repo, filename, "SHA-256")


@pytest.mark.parametrize(
    ("run", "marker"),
    [
        ("forge build --via-ir", "--via-ir"),
        ("forge build --use 0.8.21", "--use"),
        ("forge build --profile custom", "--profile"),
        ("forge build --root other", "--root"),
        ("FOUNDRY_VIA_IR=true forge build", "FOUNDRY_VIA_IR"),
        ("foundry_via_ir=true forge build", "FOUNDRY_VIA_IR"),
        ("FOUNDRY_SOLC=0.8.21 forge build", "FOUNDRY_SOLC"),
        ("FOUNDRY_SOLC_VERSION=0.8.21 forge build", "FOUNDRY_SOLC"),
        ("FOUNDRY_CONFIG=foundry.toml forge build", "FOUNDRY_CONFIG"),
        ("FOUNDRY_COMPILATION_RESTRICTIONS='[]' forge build", "FOUNDRY_COMPILATION_RESTRICTIONS"),
        ("FOUNDRY_ADDITIONAL_COMPILER_PROFILES='[]' forge build", "FOUNDRY_ADDITIONAL_COMPILER_PROFILES"),
        ("FOUNDRY_PROFILE=custom forge build", "FOUNDRY_PROFILE"),
        ("FOUNDRY_ROOT=other forge build", "FOUNDRY_ROOT"),
        ("DAPP_SOLC_VERSION=0.8.21 forge build", "DAPP_SOLC_VERSION"),
        ('echo "FOO=bar" >> "$GITHUB_ENV"', "GITHUB_ENV"),
    ],
)
def test_rejects_compiler_overrides_in_the_ci_workflow(repo: Path, run: str, marker: str) -> None:
    write_workflow(repo, run)

    assert_rejected(repo, WORKFLOW, marker)


def test_accepts_the_exact_osaka_assignment(repo: Path) -> None:
    write_workflow(repo, "FOUNDRY_TEST=src FOUNDRY_CONFIG=foundry.osaka.toml forge build src --offline")

    result = check(repo)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    "assignment",
    [
        "FOUNDRY_CONFIG=./foundry.osaka.toml",
        "FOUNDRY_CONFIG=foundry.osaka.toml.bak",
        'FOUNDRY_CONFIG="foundry.osaka.toml"',
        '"FOUNDRY_CONFIG=foundry.osaka.toml"',
        "FOUNDRY_CONFIG = foundry.osaka.toml",
        "OTHER_FOUNDRY_CONFIG=foundry.osaka.toml",
        "FOUNDRY_CONFIG=foundry.osaka.toml FOUNDRY_CONFIG=foundry.toml",
        "FOUNDRY_CONFIG=foundry.toml FOUNDRY_CONFIG=foundry.osaka.toml",
        "FOUNDRY_CONFIG=foundry.osaka.toml FOUNDRY_CONFIG=foundry.osaka.toml",
        "foundry_config=foundry.osaka.toml",
        "FOUNDRY_CONFIG=FOUNDRY.OSAKA.TOML",
    ],
)
def test_rejects_variants_of_the_osaka_assignment(repo: Path, assignment: str) -> None:
    write_workflow(repo, f"{assignment} forge build --offline")

    assert_rejected(repo, WORKFLOW, "FOUNDRY_CONFIG")


@pytest.mark.parametrize(
    ("run", "marker"),
    [
        ("export FOUNDRY_CONFIG=foundry.osaka.toml", "FOUNDRY_CONFIG"),
        ('echo FOUNDRY_CONFIG=foundry.osaka.toml >> "$GITHUB_ENV"', "FOUNDRY_CONFIG"),
        ("FOUNDRY_CONFIG=foundry.osaka.toml", "FOUNDRY_CONFIG"),
        ("FOUNDRY_CONFIG=foundry.osaka.toml forge script Deploy", "FOUNDRY_CONFIG"),
        ("FOUNDRY_CONFIG=foundry.osaka.toml forge build --via-ir", "--via-ir"),
        ("FOUNDRY_VIA_IR=true FOUNDRY_CONFIG=foundry.osaka.toml forge build", "FOUNDRY_VIA_IR"),
        (
            "FOUNDRY_CONFIG=foundry.osaka.toml forge build && FOUNDRY_CONFIG=foundry.osaka.toml forge test",
            "FOUNDRY_CONFIG",
        ),
    ],
)
def test_rejects_osaka_assignment_outside_single_forge_command(repo: Path, run: str, marker: str) -> None:
    write_workflow(repo, run)

    assert_rejected(repo, WORKFLOW, marker)


@pytest.mark.parametrize(
    ("workflow_text", "marker"),
    [
        (
            "name: CI\non: push\nenv:\n  FOUNDRY_CONFIG: foundry.osaka.toml\njobs:\n  build:\n"
            "    runs-on: ubuntu-latest\n    steps:\n      - run: forge build\n",
            "FOUNDRY_CONFIG",
        ),
        (
            WORKFLOW_HEADER
            + "    env:\n      FOUNDRY_CONFIG: foundry.osaka.toml\n    steps:\n      - run: forge build\n",
            "FOUNDRY_CONFIG",
        ),
        (
            WORKFLOW_HEADER
            + "    steps:\n      - run: forge build\n        env:\n          FOUNDRY_CONFIG: foundry.osaka.toml\n",
            "FOUNDRY_CONFIG",
        ),
        (
            WORKFLOW_HEADER
            + "    steps:\n      - uses: example/action@deadbeef\n        with:\n          args: --via-ir\n",
            "--via-ir",
        ),
        (
            WORKFLOW_HEADER
            + "    steps:\n      - run: |\n          cat <<'EOF' >> \"$GITHUB_ENV\"\n"
            + "          FOUNDRY_CONFIG=foundry.osaka.toml\n          EOF\n",
            "GITHUB_ENV",
        ),
    ],
)
def test_rejects_overrides_in_yaml_env_with_and_github_env(repo: Path, workflow_text: str, marker: str) -> None:
    (repo / WORKFLOW).write_text(workflow_text, encoding="utf-8")

    assert_rejected(repo, WORKFLOW, marker)


@pytest.mark.parametrize(
    ("config", "key"),
    [
        (CONFIG.replace(HEADER, HEADER + "via_ir = false\n"), "via_ir"),
        (CONFIG.replace(ORACLE_PIN, ""), "compilation_restrictions"),
        (CONFIG.replace(HEADER, HEADER + "auto_detect_solc = true\n"), "auto_detect_solc"),
        (
            HEADER + IR_PROFILE + ORACLE_PIN + "\n" + SOURCE_PIN,
            "compilation_restrictions",
        ),
    ],
)
def test_rejects_divergence_between_profiles(repo: Path, config: str, key: str) -> None:
    (repo / OSAKA).write_text(config, encoding="utf-8")
    assert_rejected(repo, OSAKA, key)


@pytest.mark.parametrize(
    ("block", "key"),
    [(IR_PROFILE, "additional_compiler_profiles"), (ORACLE_PIN, "compilation_restrictions")],
)
def test_rejects_removing_approved_ir_from_both_profiles(repo: Path, block: str, key: str) -> None:
    for filename in (DEFAULT, OSAKA):
        path = repo / filename
        path.write_text(path.read_text(encoding="utf-8").replace(block, ""), encoding="utf-8")
    assert_rejected(repo, DEFAULT, key)


@pytest.mark.parametrize("filename", [DEFAULT, OSAKA, *ORACLE_SOURCES, *ANCHORS, WORKFLOW])
def test_missing_required_input_fails(repo: Path, filename: str) -> None:
    (repo / filename).unlink()
    assert_rejected(repo, filename, "cannot read")


@pytest.mark.parametrize("filename", [DEFAULT, OSAKA])
def test_malformed_toml_fails(repo: Path, filename: str) -> None:
    (repo / filename).write_text("[profile.default\n", encoding="utf-8")
    assert_rejected(repo, filename, "invalid TOML")


@pytest.mark.parametrize(
    ("config", "key"),
    [
        ("", "profile.default"),
        ('profile = "default"\n', "profile.default"),
        ("[profile.ci]\n", "profile.default"),
        ('[profile]\ndefault = "bad"\n', "profile.default"),
        (CONFIG + "\n[profile]\nrelease = 123\n", "profile.release"),
        (CONFIG.replace(HEADER, HEADER + 'via_ir = "false"\n'), "via_ir"),
        (CONFIG.replace(HEADER, HEADER + "via_ir = 0\n"), "via_ir"),
        (CONFIG.replace(HEADER, HEADER + "via_ir = 1\n"), "via_ir"),
        (CONFIG.replace(HEADER, HEADER + "auto_detect_solc = 1\n"), "auto_detect_solc"),
        (CONFIG.replace(HEADER, HEADER + 'auto_detect_solc = "true"\n'), "auto_detect_solc"),
        (CONFIG.replace(HEADER, HEADER + "via_ir = true\nvia_ir = false\n"), "invalid TOML"),
        (HEADER + 'additional_compiler_profiles = "via-ir"\n' + SOURCE_PIN, "additional_compiler_profiles"),
        (HEADER + 'compilation_restrictions = ["src/**"]\n', "compilation_restrictions"),
        (CONFIG.replace('name = "via-ir"\n', ""), "additional_compiler_profiles"),
    ],
)
def test_rejects_malformed_types_duplicates_and_structure(repo: Path, config: str, key: str) -> None:
    (repo / DEFAULT).write_text(config, encoding="utf-8")
    assert_rejected(repo, DEFAULT, key)


@pytest.mark.parametrize(
    ("filename", "marker"),
    [(DEFAULT, "invalid TOML"), (ORACLE, "cannot read"), (WORKFLOW, "cannot read")],
)
def test_rejects_non_utf8_inputs(repo: Path, filename: str, marker: str) -> None:
    (repo / filename).write_bytes(b"\xff\xfe\x00")
    assert_rejected(repo, filename, marker)


# ---------------------------------------------------------------------------
# Build-info path pins, anchors, test pragmas, download pins, and CI structure.
# ---------------------------------------------------------------------------

STEPS_HEADER = f"{WORKFLOW_HEADER}    steps:\n"


def write_workflow_text(repo: Path, body: str, *, header: str = STEPS_HEADER) -> None:
    """Write a whole workflow that keeps the exact compiler download pins."""
    (repo / WORKFLOW).write_text(header + SOLC_STEP + body, encoding="utf-8")


def replace_in_workflow(repo: Path, old: str, new: str) -> None:
    """Change the fixture workflow after requiring the old text to be present."""
    path = repo / WORKFLOW
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def test_ok_message_names_the_pin_set(repo: Path) -> None:
    result = check(repo)
    assert result.returncode == 0, result.stderr
    assert "SOL-2026-7" in result.stdout
    assert "4 oracle sources, 3 anchors, 1 test pragmas" in result.stdout
    assert CHECK.read_text(encoding="utf-8").startswith(
        '"""Check the SOL-2026-7 compiler pins in the Foundry settings, pinned sources and CI workflow.'
    )


@pytest.mark.parametrize(
    ("run", "marker"),
    [
        ("forge build --build-info-path cache/info", "--build-info-path"),
        ("forge build --build-info-path=cache/info", "--build-info-path"),
        ("forge build --BUILD-INFO-PATH cache/info", "--build-info-path"),
        ("FOUNDRY_BUILD_INFO_PATH=cache/info forge build", "FOUNDRY_BUILD_INFO_PATH"),
        ("foundry_build_info_path=cache/info forge build", "FOUNDRY_BUILD_INFO_PATH"),
        ("FOUNDRY_OUT=other forge build", "FOUNDRY_OUT"),
        ("foundry_out=other forge build", "FOUNDRY_OUT"),
        ("DAPP_OUT=other forge build", "DAPP_OUT"),
        ('echo "FOUNDRY_OUT=other" >> "$GITHUB_ENV"', "FOUNDRY_OUT"),
    ],
)
def test_rejects_build_output_overrides_in_the_ci_workflow(repo: Path, run: str, marker: str) -> None:
    write_workflow(repo, run)

    assert_rejected(repo, WORKFLOW, marker)


@pytest.mark.parametrize(
    ("body", "marker"),
    [
        ("      - run: forge build\n        env:\n          FOUNDRY_OUT: other\n", "FOUNDRY_OUT"),
        ("      - run: forge build\n        env:\n          DAPP_OUT: other\n", "DAPP_OUT"),
        ("      - run: forge build\n        env:\n          FOUNDRY_BUILD_INFO_PATH: x\n", "FOUNDRY_BUILD_INFO_PATH"),
        (
            "      - uses: example/action@deadbeef\n        with:\n          args: --build-info-path x\n",
            "--build-info-path",
        ),
    ],
)
def test_rejects_build_output_overrides_in_yaml_env_and_with(repo: Path, body: str, marker: str) -> None:
    write_workflow_text(repo, body)

    assert_rejected(repo, WORKFLOW, marker)


@pytest.mark.parametrize("key", ["build_info_path", "build-info-path", "buildInfoPath", "BUILD_INFO_PATH"])
@pytest.mark.parametrize("scope", ["top", "profile", "other-profile", "restriction", "ir-profile"])
def test_rejects_build_info_path_in_every_scope(repo: Path, key: str, scope: str) -> None:
    line = f'{key} = "cache/info"\n'
    config = {
        "top": line + CONFIG,
        "profile": CONFIG.replace(HEADER, HEADER + line),
        "other-profile": CONFIG + f"\n[profile.other]\n{line}",
        "restriction": CONFIG.replace('version = "=0.8.28"\n', f'version = "=0.8.28"\n{line}'),
        "ir-profile": CONFIG.replace('name = "via-ir"\n', f'name = "via-ir"\n{line}'),
    }[scope]
    (repo / DEFAULT).write_text(config, encoding="utf-8")

    if scope in {"restriction", "ir-profile"}:
        result = check(repo)
        assert result.returncode == 1, result.stderr
        assert DEFAULT in result.stderr
        return
    assert_rejected(repo, DEFAULT, key)


@pytest.mark.parametrize(
    ("setting", "key"),
    [
        ('out = "other"', "out"),
        ('out = "out-osaka"', "out"),
        ("out = 1", "out"),
        ("ast = false", "ast"),
        ("AST = true", "AST"),
        ("ast = 0", "ast"),
        ("build_info = false", "build_info"),
        ("build-info = true", "build-info"),
        ("buildInfo = true", "buildInfo"),
        ('build_info = "true"', "build_info"),
    ],
)
def test_rejects_output_and_artifact_settings_that_hide_build_info(repo: Path, setting: str, key: str) -> None:
    (repo / DEFAULT).write_text(CONFIG.replace(HEADER, f"{HEADER}{setting}\n"), encoding="utf-8")

    assert_rejected(repo, DEFAULT, key)


def test_accepts_the_canonical_output_settings(repo: Path) -> None:
    config = CONFIG.replace(HEADER, f'{HEADER}out = "out"\nast = true\nbuild_info = true\n')
    for filename in (DEFAULT, OSAKA):
        (repo / filename).write_text(config, encoding="utf-8")

    result = check(repo)
    assert result.returncode == 0, result.stderr


def alter_anchor(repo: Path, filename: str, how: str) -> None:
    path = repo / filename
    data = path.read_bytes()
    if how == "byte":
        path.write_bytes(data[:-1] + (b"x" if data[-1:] != b"x" else b"y"))
    elif how == "crlf":
        assert b"\n" in data
        path.write_bytes(data.replace(b"\n", b"\r\n", 1))
    elif how == "symlink":
        target = repo / "test/A.t.sol"
        path.unlink()
        path.symlink_to(target)
    elif how == "ancestor":
        real = path.parent.with_name(path.parent.name + "-real")
        path.parent.rename(real)
        path.parent.symlink_to(real, target_is_directory=True)
    elif how == "absent":
        path.unlink()
    else:
        raise AssertionError(how)


@pytest.mark.parametrize("filename", ANCHORS)
@pytest.mark.parametrize(
    ("how", "marker"),
    [
        ("byte", "SHA-256 does not match the approved anchor"),
        ("crlf", "SHA-256 does not match the approved anchor"),
        ("symlink", "expected regular file"),
        ("ancestor", "expected directory without symlinks"),
        ("absent", "cannot read"),
    ],
)
def test_rejects_altered_unlinked_or_missing_anchors(repo: Path, filename: str, how: str, marker: str) -> None:
    alter_anchor(repo, filename, how)

    assert_rejected(repo, filename.split("/")[1], marker)


def case_sensitive(directory: Path) -> bool:
    probe = directory / "CaseProbe"
    probe.write_text("x", encoding="utf-8")
    try:
        return not (directory / "caseprobe").exists()
    finally:
        probe.unlink()


@pytest.mark.parametrize(
    "source",
    [
        "pragma solidity ^0.8.28;\n",
        "pragma solidity 0.8.21;\n",
        "pragma solidity >=0.8.28;\n",
        "pragma solidity =0.8.28;\npragma solidity =0.8.28;\n",
        "// pragma solidity =0.8.28;\n",
        "/* pragma solidity =0.8.28; */\n",
        'string constant X = "pragma solidity =0.8.28;";\n',
        "",
    ],
)
@pytest.mark.parametrize("name", ["test/Extra.sol", "test/deep/Extra.sol", "script/Deploy.s.sol", "test/Upper.SOL"])
def test_rejects_inexact_pragmas_under_test_and_script(repo: Path, source: str, name: str) -> None:
    target = repo / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source, encoding="utf-8")

    assert_rejected(repo, name, "pragma solidity must pin exactly =0.8.28")


def test_counts_exact_pragmas_in_upper_case_suffix_and_script(repo: Path) -> None:
    (repo / "test/Upper.SOL").write_text(TEST_PRAGMA, encoding="utf-8")
    (repo / "script").mkdir()
    (repo / "script/Deploy.s.sol").write_text(TEST_PRAGMA, encoding="utf-8")

    result = check(repo)
    assert result.returncode == 0, result.stderr
    assert "3 test pragmas" in result.stdout


@pytest.mark.parametrize("where", ["test/Link.sol", "test/Link.SOL", "test/linkdir"])
def test_rejects_symlinks_in_test(repo: Path, where: str) -> None:
    link = repo / where
    link.symlink_to(
        repo / "test/A.t.sol" if where != "test/linkdir" else repo / "test/base",
        target_is_directory=where == "test/linkdir",
    )

    assert_rejected(repo, where, "symlinks are forbidden")


def test_rejects_a_symlinked_test_directory(repo: Path) -> None:
    (repo / "elsewhere").mkdir()
    (repo / "test/A.t.sol").rename(repo / "elsewhere/A.t.sol")
    for name in ("base", "harness", "spend"):
        (repo / "test" / name).rename(repo / "elsewhere" / name)
    (repo / "test").rmdir()
    (repo / "test").symlink_to(repo / "elsewhere", target_is_directory=True)

    result = check(repo)
    assert result.returncode == 1
    assert "expected directory without symlinks" in result.stderr


@pytest.mark.parametrize("kind", ["file", "dangling-symlink"])
def test_rejects_a_non_directory_script_root(repo: Path, kind: str) -> None:
    script = repo / "script"
    if kind == "file":
        script.touch()
    else:
        script.symlink_to(repo / "missing", target_is_directory=True)

    assert_rejected(repo, "script", "expected directory without symlinks")


def test_rejects_case_aliases_of_an_anchor(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    alias = "test/Base/P256Anchor.sol"
    if case_sensitive(repo):
        (repo / "test/Base").mkdir()
        (repo / alias).write_text(TEST_PRAGMA, encoding="utf-8")
        assert_rejected(repo, alias, "anchor alias")
        return

    # On a case-insensitive file system the alias cannot exist next to the anchor, so list it explicitly.
    monkeypatch.syspath_prepend(str(CHECK.parent))
    import check_compiler_pins as pins

    real_walk = os.walk

    def walk(top, *args, **kwargs):
        yield from real_walk(top, *args, **kwargs)
        if str(top) == "test":
            yield "test/Base", [], ["P256Anchor.sol"]

    monkeypatch.chdir(repo)
    monkeypatch.setattr(pins.os, "walk", walk)
    with pytest.raises(ValueError, match="anchor alias"):
        pins.check_test_pragmas()


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (SOLC_BUILDS, SOLC_BUILDS.replace("0.8.21+", "v0.8.21+")),
        (SOLC_BUILDS, SOLC_BUILDS.replace("0.8.28+commit.7893614a", "0.8.28+commit.7893614b")),
        (SOLC_BUILDS, "for build in 0.8.28+commit.7893614a 0.8.21+commit.d9974bed; do"),
        (SOLC_SHA_21, SOLC_SHA_21.replace("f2857a", "f2857b", 1)),
        (SOLC_SHA_28, SOLC_SHA_28.replace("solc-0.8.28", "solc-0.8.21")),
        (SOLC_URL, SOLC_URL.replace("linux-amd64", "linux-arm64")),
        (SOLC_URL, SOLC_URL.replace("-v$build", "-$build")),
        (SOLC_URL, f'{SOLC_URL}"\n            echo "{SOLC_URL}'),
        (SOLC_SHA_21 + "\n", SOLC_SHA_21 + "\n          " + SOLC_SHA_21 + "\n"),
        (SOLC_SHA_28 + "\n", ""),
        (SOLC_SHA_21 + "\n", ""),
        (f"          {SOLC_BUILDS}\n", ""),
        (f"          {SOLC_BUILDS}\n", f"          {SOLC_BUILDS}\n          {SOLC_BUILDS}\n"),
    ],
)
def test_rejects_altered_solc_download_pins(repo: Path, old: str, new: str) -> None:
    replace_in_workflow(repo, old, new)

    assert_rejected(repo, WORKFLOW, "solc download pin")


def test_rejects_a_workflow_without_any_download_pin(repo: Path) -> None:
    (repo / WORKFLOW).write_text(f"{STEPS_HEADER}      - run: forge build\n", encoding="utf-8")

    assert_rejected(repo, WORKFLOW, "solc download pin")


@pytest.mark.parametrize("run", ["forge build --force --build-info", "forge build --offline"])
def test_download_pin_check_does_not_hide_the_override_scan(repo: Path, run: str) -> None:
    write_workflow(repo, f"{run} --via-ir")

    assert_rejected(repo, WORKFLOW, "--via-ir")


def test_checks_the_live_tree() -> None:
    result = subprocess.run([sys.executable, str(CHECK)], cwd=ROOT, capture_output=True, text=True, check=False)

    assert result.returncode == 0, result.stderr
    assert "SOL-2026-7" in result.stdout


def test_no_retired_via_ir_marker_remains_in_the_tree() -> None:
    marker = "SOLC-" + "VIAIR"
    index_options = [] if (ROOT / ".git").exists() else ["--no-index"]
    result = subprocess.run(
        ["git", "grep", "-n", *index_options, "-e", marker, "--", "."],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 1, result.stdout + result.stderr
    assert result.stdout == ""


# --- static structure of the real CI workflow ---------------------------------------------------


def workflow_commands(text: str) -> list[list[str]]:
    """Return the shell commands of each step, joined across backslash continuations."""
    steps: list[list[str]] = [[]]
    pending = ""
    for raw in text.splitlines():
        if raw.startswith("      - "):
            steps.append([])
            pending = ""
        line = raw.strip()
        if pending:
            line = pending + " " + line
            pending = ""
        if line.endswith("\\"):
            pending = line[:-1].rstrip()
            continue
        steps[-1].append(line)
    return steps


def real_workflow() -> str:
    return (ROOT / WORKFLOW).read_text(encoding="utf-8")


def all_commands(text: str, needle: str) -> list[str]:
    return [line for step in workflow_commands(text) for line in step if needle in line]


def test_every_build_info_check_has_the_exact_arguments() -> None:
    commands = all_commands(real_workflow(), "check_build_info.py")
    assert len(commands) == 4
    seen = set()
    for command in commands:
        tokens = command.split()
        assert tokens[:3] == ["python", "-B", ".github/tools/check_build_info.py"], command
        out = tokens[3]
        config = tokens[tokens.index("--config") + 1]
        mode = tokens[tokens.index("--mode") + 1]
        assert (out, config) in {("out", DEFAULT), ("out-osaka", OSAKA)}, command
        assert mode in {"full", "src-only"}, command
        assert ("--codehash-view" in tokens) == (mode == "full"), command
        assert tokens.count("--config") == tokens.count("--mode") == 1
        seen.add((out, mode))
    assert seen == {("out", "full"), ("out", "src-only"), ("out-osaka", "full"), ("out-osaka", "src-only")}


def test_the_osaka_assignment_is_neutralised_on_every_osaka_line(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.syspath_prepend(str(CHECK.parent))
    import check_compiler_pins as pins

    osaka_lines = [line for line in real_workflow().splitlines() if "FOUNDRY_CONFIG=foundry.osaka.toml" in line]
    assert len(osaka_lines) == 5
    for line in osaka_lines:
        remainder = pins.OSAKA_LINE.sub(r"\g<prefix>", line, count=1)
        assert "FOUNDRY_CONFIG" not in remainder, line
    continuations = [line for line in real_workflow().splitlines() if "--out out-osaka" in line]
    assert continuations
    for line in continuations:
        assert not any(item.lower() in line.lower() for item in pins.WORKFLOW_OVERRIDES), line


def test_the_osaka_config_argument_passes_the_scan_and_other_prefixes_do_not(repo: Path) -> None:
    write_workflow(
        repo, "python -B .github/tools/check_build_info.py out-osaka --config foundry.osaka.toml --mode src-only"
    )
    result = check(repo)
    assert result.returncode == 0, result.stderr

    write_workflow(repo, "FOUNDRY_CONFIG=foundry.osaka.toml python -B .github/tools/check_build_info.py out-osaka")
    assert_rejected(repo, WORKFLOW, "FOUNDRY_CONFIG")


def test_every_forge_build_is_forced_cleaned_and_followed_by_the_check() -> None:
    builds = 0
    base_paths = {"out", "out-osaka", "cache/solidity-files-cache.json", "cache/osaka"}
    for step in workflow_commands(real_workflow()):
        for i, line in enumerate(step):
            tokens = line.split()
            if "forge" not in tokens:
                continue
            forge = tokens.index("forge")
            if tokens[forge + 1 : forge + 2] != ["build"]:
                continue
            builds += 1
            assert "--force" in tokens and "--build-info" in tokens, line
            osaka = "FOUNDRY_CONFIG=foundry.osaka.toml" in tokens[:forge]
            out, config = ("out-osaka", OSAKA) if osaka else ("out", DEFAULT)
            mode = "src-only" if tokens[forge + 2 : forge + 3] == ["src"] else "full"
            expected_paths = base_paths
            if mode == "full":
                expected_paths = base_paths | {"cache/codehash-default", "cache/codehash-osaka"}
            cleaners = [entry.split()[3:] for entry in step[:i] if entry.startswith("rm -rf -- ")]
            assert cleaners and set(cleaners[-1]) == expected_paths, line
            next_command = next((entry.split() for entry in step[i + 1 :] if entry and not entry.startswith("#")), [])
            expected_check = [
                "python",
                "-B",
                ".github/tools/check_build_info.py",
                out,
                "--config",
                config,
                "--mode",
                mode,
            ]
            if mode == "full":
                view = "cache/codehash-osaka" if osaka else "cache/codehash-default"
                expected_check += ["--codehash-view", view]
            assert next_command == expected_check, line
    assert builds == 4


def test_the_workflow_has_no_skip_anchor_import_or_oracle_build() -> None:
    text = real_workflow()
    assert not re.search(r"(?:^|\s)--skip(?:\s|=|$)", text)
    assert "import_anchors" not in text
    assert "forge build lib/p256-verifier" not in text
    tests = all_commands(text, "forge test")
    assert len(tests) == 5
    for command in tests:
        assert "--offline" in command.split() and "--no-compile" not in command.split(), command
