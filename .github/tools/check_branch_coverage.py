"""Enforce 100% branch coverage across production Solidity sources from a Foundry LCOV report.

Foundry emits `SF:<path>` records and `BRDA:<line>,<block>,<branch>,<taken>` entries for each
branch in compiled sources. This gate inspects every `src/` source file recorded in the report
and fails if any branch has `taken` equal to `0` or `-`, or if no `src/` branch records exist.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def parse_lcov(text: str, *, include_prefix: str = "src/") -> tuple[dict[str, int], list[str]]:
    """Parse LCOV text and return (per-file branch totals, list of uncovered branch descriptions)."""
    current_file: str | None = None
    totals: dict[str, int] = {}
    uncovered: list[str] = []

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("SF:"):
            sf = line[3:].strip().replace("\\", "/")
            while sf.startswith("./"):
                sf = sf[2:]
            if sf.startswith(include_prefix):
                current_file = sf
            elif f"/{include_prefix}" in sf:
                head, tail = sf.rsplit(f"/{include_prefix}", 1)
                head_parts = set(head.split("/"))
                current_file = f"{include_prefix}{tail}" if not (head_parts & {"lib", "test"}) else None
            else:
                current_file = None
            if current_file is not None:
                totals.setdefault(current_file, 0)
        elif line == "end_of_record":
            current_file = None
        elif line.startswith("BRDA:") and current_file is not None:
            parts = line[5:].split(",")
            if len(parts) != 4:
                raise ValueError(f"lcov line {lineno}: malformed BRDA record: {line!r}")
            src_line, block_id, branch_id, taken = (part.strip() for part in parts)
            totals[current_file] = totals.get(current_file, 0) + 1
            if taken in {"-", "0"}:
                uncovered.append(
                    f"{current_file}:{src_line} (block {block_id}, branch {branch_id}, taken={taken})"
                )
            else:
                try:
                    count = int(taken)
                except ValueError as error:
                    raise ValueError(f"lcov line {lineno}: non-integer BRDA count {taken!r}") from error
                if count <= 0:
                    uncovered.append(
                        f"{current_file}:{src_line} (block {block_id}, branch {branch_id}, taken={taken})"
                    )
    return totals, uncovered


def check_lcov_file(
    path: Path,
    *,
    include_prefix: str = "src/",
    required_files: set[str] | None = None,
) -> tuple[int, int, list[str]]:
    """Validate an LCOV file and return (file_count, total_branches, uncovered_list)."""
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise ValueError(f"{path}: cannot read LCOV report: {error}") from error

    totals, uncovered = parse_lcov(content, include_prefix=include_prefix)
    total_branches = sum(totals.values())
    if not totals or total_branches == 0:
        raise ValueError(f"{path}: no BRDA branch records found under {include_prefix!r}")
    if required_files is not None:
        missing = sorted(f for f in required_files if f not in totals)
        if missing:
            raise ValueError(
                f"{path}: missing coverage records for expected files: {', '.join(missing)}"
            )
    return len(totals), total_branches, uncovered


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail if any Solidity branch under src/ has zero coverage in an LCOV report."
    )
    parser.add_argument("lcov", type=Path, help="Path to Foundry lcov.info report")
    parser.add_argument(
        "--prefix",
        default="src/",
        help="Source path prefix to gate (default: src/)",
    )
    args = parser.parse_args(argv)

    try:
        file_count, total_branches, uncovered = check_lcov_file(args.lcov, include_prefix=args.prefix)
    except ValueError as error:
        print(f"check_branch_coverage: {error}", file=sys.stderr)
        return 1

    if uncovered:
        print(
            f"check_branch_coverage: FAIL {len(uncovered)}/{total_branches} uncovered branches "
            f"across {file_count} files under {args.prefix}:",
            file=sys.stderr,
        )
        for item in uncovered:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(
        f"check_branch_coverage: OK {total_branches}/{total_branches} branches covered "
        f"across {file_count} files under {args.prefix}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
