"""Check that two Foundry profiles compile the deployed contracts to identical bytecode.

The default profile and the execution profile (`foundry.osaka.toml`) differ
only in execution settings, so every deployed contract (those compiled from
`src/` plus the vendored P-256 verifier, as selected by `forge_artifacts`) must
have the same creation code and runtime code in both outputs. The outputs are built
outside this tool::

    forge build                                                  # -> out/
    FOUNDRY_CONFIG=foundry.osaka.toml forge build --out out-osaka  # -> out-osaka/

Usage::

    profile_bytecode_identity.py [--a DIR] [--b DIR]

The defaults are `<repo>/out` (side `a`) and `<repo>/out-osaka` (side `b`).
Bytecode objects are compared as hex strings without regard to letter case.
"""

import argparse
import sys
from pathlib import Path

if not __package__:
    # Run as a file: make the repository root importable for the imports below.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.tools import cli, forge_artifacts  # noqa: E402

TOOL = "profile_bytecode_identity"
SIDES = ("a", "b")


def _parser() -> cli.StrictArgumentParser:
    """Build the command-line parser."""
    parser = cli.StrictArgumentParser(TOOL)
    parser.add_argument("--a", default=str(cli.REPO_ROOT / "out"))
    parser.add_argument("--b", default=str(cli.REPO_ROOT / "out-osaka"))
    return parser


def _name_findings(
    name: str, left: forge_artifacts.NameGroup | None, right: forge_artifacts.NameGroup | None
) -> list[str]:
    """Return the findings of one contract name, in the normative order.

    DUPLICATE_ARTIFACT (side a, then b), UNLINKED (once), ONLY_IN, then DIFF for
    the runtime code and the creation code. A duplicated or unlinked name gets
    no DIFF lines, because there is no single code to compare.
    """
    findings: list[str] = []
    for side, group in zip(SIDES, (left, right), strict=True):
        if group is not None and group.duplicate:
            findings.append(f"DUPLICATE_ARTIFACT: {name}: {side}")
    if any(group is not None and group.unlinked for group in (left, right)):
        findings.append(f"UNLINKED: {name}")
    if right is None:
        findings.append(f"ONLY_IN: {name}: a")
    elif left is None:
        findings.append(f"ONLY_IN: {name}: b")
    elif left.usable and right.usable:
        a, b = left.artifacts[0], right.artifacts[0]
        if a.runtime_code.lower() != b.runtime_code.lower():
            findings.append(f"DIFF: {name}.deployedBytecode")
        if a.creation_code.lower() != b.creation_code.lower():
            findings.append(f"DIFF: {name}.bytecode")
    return findings


def _discover(directory: str, side: str) -> dict[str, forge_artifacts.NameGroup]:
    """Discover the selected artifacts of one side, labelling error paths with the side."""
    return forge_artifacts.group_by_name(forge_artifacts.discover(Path(directory), f"{side}/"))


def _run(args: argparse.Namespace) -> tuple[list[str], str]:
    """Compare the two output directories."""
    groups = []
    for directory, side in ((args.a, "a"), (args.b, "b")):
        if not Path(directory).is_dir():
            raise cli.ToolError("OUT_MISSING", directory)
        groups.append(_discover(directory, side))
    # Side a is discovered completely, errors included, before side b.
    left_groups, right_groups = groups
    names = sorted(set(left_groups) | set(right_groups))
    findings = [
        finding for name in names for finding in _name_findings(name, left_groups.get(name), right_groups.get(name))
    ]
    return findings, f"OK {len(names)} contracts"


def main(argv: list[str]) -> int:
    """Run the tool on `argv` (without the program name) and return its exit code."""
    return cli.run(TOOL, argv, _parser(), _run)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
