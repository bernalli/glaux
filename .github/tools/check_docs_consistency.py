"""Enforce documentation consistency, link integrity, and public boundary rules."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

STATUS_DOCS = (
    "README.md",
    "SECURITY.md",
    "docs/licences.md",
    "docs/overview.md",
    "docs/concepts.md",
    "docs/primitives.md",
    "docs/keys-and-signatures.md",
    "docs/multichain.md",
    "docs/post-quantum.md",
    "docs/threat-model.md",
    "docs/client-guidance.md",
    "docs/comparison.md",
    "docs/whitepaper.md",
    "docs/milestones.md",
    "docs/faq.md",
    "docs/recovery-walkthrough.md",
    "docs/evidence.md",
    "docs/spec/README.md",
)

LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("internal decision ID", re.compile(r"\bD-\d+\b")),
    ("internal finding ID", re.compile(r"\bF-\d+\b")),
    ("internal security tag", re.compile(r"\bF-SEC\d+\b")),
    ("internal ADR ID", re.compile(r"\bADR-\d+\b")),
    ("internal requirement ID", re.compile(r"\bC-5\b")),
    ("internal revision ID", re.compile(r"\brev\.17\b", re.IGNORECASE)),
    ("internal scenario matrix", re.compile(r"15-year " + r"scenario matrix", re.IGNORECASE)),
    ("internal compiler constraint ID", re.compile(r"\bSOLC-" + r"VIAIR-\d+\b")),
    (
        "internal AI process leak",
        re.compile(r"three analysis " + r"passes|prior ai-assisted " + r"reviews", re.IGNORECASE),
    ),
    ("AI commit trailer", re.compile(r"Co-Authored-" + r"By:", re.IGNORECASE)),
)

_AI_NAMES = ("Ge" + "mini", "Open" + "Code", "Clau" + "de", "Co" + "dex")
ATTRIBUTION = (
    f"{_AI_NAMES[0]}, {_AI_NAMES[1]}, {_AI_NAMES[2]}, and {_AI_NAMES[3]} assisted with implementation and review."
)
PROSE_LEAK_RE = re.compile(
    rf"\b(?:review_pack|{'|'.join(_AI_NAMES)})\b|(?<![\w/])(?:/(?:Users|home)/|~/)[\w.-]+/",
    re.IGNORECASE,
)
CODE_SPAN_RE = re.compile(r"(?<!`)(`+)(?!`)(.*?)\1(?!`)")
LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
SPEC_REF_RE = re.compile(r"§\d+(?:\.\d+)?(?:-bis)?")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")
CHANGELOG_VERSION_RE = re.compile(r"^##\s+\[(\d+\.\d+\.\d+)\]")
STATUS_VERSION = r"\d+\.\d+\.\d+(?:-[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?"
STATUS_PHRASE_VERSION_RE = re.compile(
    rf"(?:Release\s+`?v({STATUS_VERSION})`?(?:\s*\([^)]*\))?"
    r"\s+(?:is\s+unaudited\s+and\s+)?runs\s+in\s+the\s+local\s+test\s+bench\s+only"
    rf"|at\s+release\s+`?v({STATUS_VERSION})`?"
    rf"|glaux\s+`?v({STATUS_VERSION})`?\s+is\s+an\s+\*\*unaudited"
    rf"|`?v({STATUS_VERSION})`?,\s+local\s+test\s+bench\s+only)",
    re.IGNORECASE,
)
# Section titles and scope statements that describe a release as current; historical lineage such as
# "included since v0.1.0", "+510 B vs v0.3.0", or "the v0.3.0 tag build" deliberately does not match.
STATUS_SECTION_VERSION_RE = re.compile(
    rf"\bWhat\s+`?v({STATUS_VERSION})`?\s+(?:contains|includes)\b"
    rf"|\bWhat\s+is\s+not\s+in\s+`?v({STATUS_VERSION})`?"
    rf"|\bStatus\s+at\s+(?:tag\s+)?`?v({STATUS_VERSION})`?"
    rf"|\bcurrent\s+(?:pre-)?release(?:\s+tag)?\s+`?v({STATUS_VERSION})`?"
    rf"|\b(?:inactive|(?<![A-Za-z0-9-])off|not\s+(?:yet\s+)?implemented|reserved-zero)\s+(?:in|through)\s+`?v({STATUS_VERSION})`?"
    rf"|\babsent\s+from\s+`?v({STATUS_VERSION})`?"
    rf"|\b(?:compact\s+selectors|implemented\s+ports)\s+in\s+`?v({STATUS_VERSION})`?",
    re.IGNORECASE,
)
# Match release labels and predicates, including Markdown table cells.
UNRELEASED_VERSION_TEMPLATE = (
    r"(?:\bunreleased\b[\s*_`,:|(\[–—-]*(?:(?:release|version|candidate|tree|build|tag)\s+[*_`]*)?"
    r"\bv{version}(?![\w+-]|\.\d)"
    r"|\bv{version}(?![\w+-]|\.\d)[\s*_`:|(\[–—-]*(?:(?:tree|build|release|candidate)\s+[*_`]*)?"
    r"(?:(?:is|remains)\s+[*_`]*)?(?:(?:still|currently|as yet)\s+[*_`]*)?(?:an\s+[*_`]*)?\bunreleased\b)"
)
AUTHOR_VOICE_RE = re.compile(r"\b(?:we|our|ours|ourselves)\b", re.IGNORECASE)
URL_RE = re.compile(r"https?://\S+")
MARKDOWN_LINK_TEXT_RE = re.compile(r"\[([^\]]*)\]\(([^)]*)\)")
CODE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])((?:src|scripts|test|docs|\.github)/[A-Za-z0-9_./-]+\.[A-Za-z0-9]+)(?![A-Za-z0-9_./-])"
)
CI_NO_MATCH_RE = re.compile(
    r"(--no-match-(?:path|contract|test))(?:\s+|=)(?:'([^']+)'|\"([^\"]+)\"|([^\s'\"`]+))"
)

_UPGRADE_CHANNEL = (
    r"\b(?:(?:core[-\s]+)?(?:code[-\s]+)?(?:update|upgrade)[-\s]+channel"
    r"|(?:core[-\s]+)?code[-\s]+(?:updates?|upgrades?)|core[-\s]+upgrades?)\b"
)
_UPGRADE_SUBJECT = (
    rf"(?:{_UPGRADE_CHANNEL}|(?:\bSpecification\s+)?§\s*8(?:\.\d+)?(?!\d|\.\d)(?:\s+(?:code\s+)?upgrades)?"
    r"|\b(?:routing|dispatch)\s+(?:for|of)\s+UPGRADED\b|\bSEL_UPGRADE\b)"
)
_UPGRADE_ACCOUNT_STATE = (
    r"(?:not\s+(?:(?:yet|currently)\s+)?(?:active|available|enabled|live)|inactive|off|disabled|unavailable)"
)
_RESERVED_ZERO = r"reserved(?:[-\s]+|\s+to\s+)zero"
_UPGRADE_UNAVAILABLE = (
    rf"(?:{_UPGRADE_ACCOUNT_STATE}|not\s+(?:(?:yet|currently)\s+)?(?:been\s+)?(?:implemented|shipped)|unimplemented"
    rf"|absent|missing|{_RESERVED_ZERO}|(?:only\s+)?(?:a\s+)?future[-\s]+(?:only|design|work)"
    r"|(?:planned|scheduled)\s+for\s+(?:a\s+)?future\s+release"
    r"|will\s+(?:ship|be\s+(?:implemented|available))\s+in\s+(?:a\s+)?future\s+release"
    r"|(?:does|do)\s+not\s+exist"
    r"|(?:design|specification)[-\s]+only)"
    r"(?![\w-])"
)
_UPGRADE_COPULA = r"(?:is|are|stays?|stayed|remains?|remained|was|were|being|(?:has|have|had)(?:\s+been)?)\s+"
UPGRADE_STALE_RE = re.compile(
    rf"{_UPGRADE_SUBJECT}[\s,:|–—-]+(?:(?:which\s+)?{_UPGRADE_COPULA})?"
    rf"(?:(?:specified|documented|defined)\s+but\s+(?:{_UPGRADE_COPULA})?)?"
    r"(?:(?:still|currently|(?:specified|described|marked)\s+as)\s+)*"
    rf"{_UPGRADE_UNAVAILABLE}"
    rf"|\b{_UPGRADE_UNAVAILABLE}\s+(?:the\s+)?{_UPGRADE_SUBJECT}"
    rf"|\b(?:there\s+(?:is|are)\s+no|(?:does|do)\s+not\s+(?:implement|support|include|ship))"
    rf"\s+(?:the\s+)?{_UPGRADE_SUBJECT}"
    rf"|\bUPGRADED\s+(?:(?:bit|flag)\s+)?(?:{_UPGRADE_COPULA})?(?:still\s+)?{_RESERVED_ZERO}\b",
    re.IGNORECASE,
)
UPGRADE_UNRELATED_SUBJECT_RE = re.compile(r"\b(?:dependency|Foundry|module|package)(?:['’]s)?\s+$", re.IGNORECASE)
UPGRADE_BARE_SECTION_RE = re.compile(r"\s*`?§\s*8(?:\.\d+)?`?\s*")
UPGRADE_ACCOUNT_STATE_RE = re.compile(rf"\b{_UPGRADE_ACCOUNT_STATE}(?![\w-])", re.IGNORECASE)
UPGRADE_ACCOUNT_SCOPE_RE = re.compile(
    r"\b(?:on|for|in)\s+(?:(?:an?|the|this|that|each)\s+)?"
    r"(?:(?:new|newly\s+initialized|unupgraded|base|lagging|selected|particular|given|specific)\s+)*"
    r"(?:accounts?|cop(?:y|ies))\b(?!\s+(?:API|code|contract|implementation)\b)"
    r"|\b(?:before|until)\s+(?:(?:the\s+)?(?:first\s+)?(?:core\s+)?activation"
    r"|(?:an?|the)\s+(?:first\s+)?(?:authorized\s+)?(?:core\s+)?upgrade\s+is\s+(?:applied|delivered|authorized))\b",
    re.IGNORECASE,
)
MARKDOWN_LIST_ITEM_RE = re.compile(r"^(?:[-+*]|\d{1,9}[.)])\s+")
MARKDOWN_STANDALONE_LINE_RE = re.compile(r"^(?:#{1,6}(?:\s|$)|\||(?:[-*_]\s*){3,}$|[=-]+$)")
MARKDOWN_EMPHASIS_RE = re.compile(r"(?<!\w)_+|_+(?!\w)|[`*]")

_OLD_CHECKS_INITCODE = r"`?18,(?:403|428)\s*(?:B|bytes?)\b`?"
GLAUX_CHECKS_INITCODE_STALE_RE = re.compile(
    rf"(?:\binitcode(?:\s+size)?(?:\s+(?:is|of|was))?(?:\s+now)?\s*[:=]?\s*{_OLD_CHECKS_INITCODE}"
    rf"|{_OLD_CHECKS_INITCODE}\s+(?:unlinked\s+)?initcode\b"
    rf"|/\s*(?=`){_OLD_CHECKS_INITCODE}"
    rf"|^\s*\|\s*`?GlauxChecks`?\s*\|(?:[^|\n]+\|)*\s*{_OLD_CHECKS_INITCODE}(?=\s*\|))"
    r"(?!`?\s+(?:at|in|from|for)\s+(?:the\s+(?:prior|previous|older)\s+(?:tag|release|build)\b|`?v0\.[34]\.0\b))",
    re.IGNORECASE,
)
HISTORICAL_EVIDENCE_HEADING_RE = re.compile(r"^##\s+Release\s+`?v0\.[34]\.0`?\s+local measurements\b")

# Retired claims that contradict the current tree: (description, pattern, exempt paths).
STALE_CLAIMS: tuple[tuple[str, re.Pattern[str], frozenset[str]], ...] = (
    (
        "stale claim that ERC-6492 is not tested end to end",
        re.compile(
            r"\bERC-6492\b(?:(?!\b(?:ERC-6492|external|third-party|public-network)\b)[^\n.;])*?"
            r"(?:not yet tested end to end|end-to-end test(?:ing|s)?\s+(?:(?:remains?|is|are)\s+)?pending)"
            r"|End-to-end ERC-6492 test(?:ing|s)?\s+(?:(?:remains?|is|are)\s+)?pending",
            re.IGNORECASE,
        ),
        frozenset(),
    ),
    (
        "ambiguous 'qualified account creation' or 'until post-quantum creation is qualified'"
        " (use 'atomic account creation'; state the standing limit)",
        re.compile(
            r"\bqualified account creation\b|until post-quantum(?: account)? creation is qualified", re.IGNORECASE
        ),
        frozenset(),
    ),
    (
        "stale GlauxChecks constructor claim (it pins EXTCODEHASH against SLH_VERIFIER_HASH)",
        re.compile(
            r"\b(?:reject|refus)(?:s|es|ing)\s+an\s+SLH\s+verifier\s+address\s+equal\s+to\b",
            re.IGNORECASE,
        ),
        frozenset({"CHANGELOG.md"}),
    ),
    (
        "stale GlauxChecks initcode 18,403 B or 18,428 B (v0.5.0: 20,685 B before constructor arguments)",
        GLAUX_CHECKS_INITCODE_STALE_RE,
        frozenset({"CHANGELOG.md"}),
    ),
    (
        "stale claim that the Specification §8 user-controlled upgrade channel is unavailable",
        UPGRADE_STALE_RE,
        frozenset({"CHANGELOG.md"}),
    ),
    (
        "stale claim that glaux does not implement ERC-7579 (opt-in Glaux7579Adapter shipped in v0.6.0)",
        re.compile(r"\bdoes not implement\s+(?:EIP-7702\s+or\s+)?ERC-7579\b", re.IGNORECASE),
        frozenset({"CHANGELOG.md"}),
    ),
    (
        "stale SDK version 0.1.0-alpha.0 outside CHANGELOG.md (current SDK version is in sdk/package.json)",
        re.compile(r"\b0\.1\.0-alpha\.0\b"),
        frozenset({"CHANGELOG.md"}),
    ),
)

# Retired client-kit negations, enforced only once the TypeScript SDK package exists (sdk/package.json).
SDK_PACKAGE_PATH = "sdk/package.json"
SDK_PAST_RELEASE_RE = re.compile(r"\s+shipped\s+in\s+`?v(\d+\.\d+\.\d+)\b", re.IGNORECASE)
SDK_STALE_CLAIMS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "stale claim that no public client kit exists (the TypeScript SDK ships in sdk/)",
        re.compile(
            r"\bno (?:public )?client (?:kit|SDK)\b(?!\s+(?:(?:is |has been )?published )?(?:on|to) npm\b)"
            r"|\bclient (?:kit|SDK) does not ship\b(?!\s+(?:on|to|via) npm\b)"
            r"|\bwithout a (?:public )?client (?:kit|SDK)\b"
            r"|\bexcludes? a (?:public )?client (?:kit|SDK)\b"
            r"|\b(?:public )?client (?:kit|SDK) is outside\b"
            r"|\b(?:public )?client (?:kit|SDK) sits in\s+(?:the\s+roadmap|(?:\[?`?(?:docs/)?milestones))\b"
            r"|\b(?:public )?client (?:kit|SDK) remains open\b"
            r"|\bclient (?:kit|SDK) (?:is )?on (?:the )?(?:public )?roadmap\b",
            re.IGNORECASE,
        ),
    ),
)

README_REQUIRED_TOKENS: tuple[str, ...] = (
    "COLD_HASH",
    "CHECKS_HASH",
    "543",
    "618",
    "BUILDING.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "docs/licences.md",
    "docs/threat-model.md",
    "docs/recovery-walkthrough.md",
    "docs/evidence.md",
    "docs/client-guidance.md",
    "docs/comparison.md",
    "docs/milestones.md",
    "docs/faq.md",
    "glaux-eth@protonmail.com",
    "[@bernalli](https://github.com/bernalli)",
)


@dataclass(frozen=True)
class Finding:
    code: str
    path: str
    line: int
    message: str

    def format(self) -> str:
        return f"[{self.code}] {self.path}:{self.line}: {self.message}"


def _strip_fences(lines: list[str]) -> list[tuple[int, str]]:
    """Return 1-based (line_no, text) tuples outside fenced code blocks."""
    out: list[tuple[int, str]] = []
    fence: str | None = None
    for idx, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        if fence is None:
            if stripped.startswith("```") or stripped.startswith("~~~"):
                fence = stripped[:3]
                continue
            out.append((idx, line))
        elif stripped.startswith(fence):
            fence = None
    return out


def _strip_inline_code(line: str) -> str:
    # Keep a nonempty link label while hiding literal Markdown in code spans.
    return CODE_SPAN_RE.sub(" ", line)


def _strip_links_for_spec_scan(line: str) -> str:
    return re.sub(r"\[[^\]]*\]\([^)]*\)", "", line)


def _slugify_heading(raw_heading: str) -> str:
    text = raw_heading.strip()
    text = re.sub(r"\s+#+\s*$", "", text)
    text = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)

    def strip_emphasis(prose: str) -> str:
        return re.sub(r"(?<!\w)(_+)(.+?)\1(?!\w)", r"\2", prose)

    parts = []
    end = 0
    for span in CODE_SPAN_RE.finditer(text):
        parts.extend((strip_emphasis(text[end : span.start()]), span[2]))
        end = span.end()
    text = "".join(parts) + strip_emphasis(text[end:])
    text = text.lower()
    text = re.sub(r"[^\w\s-]", "", text)
    text = re.sub(r"\s", "-", text)
    return text


def _collect_headings(path: Path) -> set[str]:
    slugs: set[str] = set()
    lines = path.read_text(encoding="utf-8").splitlines()
    for _, line in _strip_fences(lines):
        match = HEADING_RE.match(line)
        if not match:
            continue
        base = _slugify_heading(match.group(2))
        if not base:
            continue
        slug = base
        count = 0
        while slug in slugs:
            count += 1
            slug = f"{base}-{count}"
        slugs.add(slug)
    return slugs


def _latest_changelog_version(repo_root: Path) -> str | None:
    changelog = repo_root / "CHANGELOG.md"
    if not changelog.is_file():
        return None
    for line in changelog.read_text(encoding="utf-8").splitlines():
        match = CHANGELOG_VERSION_RE.match(line)
        if match:
            return match.group(1)
    return None


def _has_non_canonical_lock(repo_root: Path) -> bool:
    lock_path = repo_root / "codehash.lock"
    if not lock_path.is_file():
        return False
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    return any(entry.get("canonical") is False for entry in data.get("contracts", []))


def _markdown_files(repo_root: Path) -> list[Path]:
    files: list[Path] = []
    for candidate in sorted(repo_root.glob("*.md")):
        if candidate.is_file():
            files.append(candidate)
    docs_dir = repo_root / "docs"
    if docs_dir.is_dir():
        files.extend(sorted(p for p in docs_dir.rglob("*.md") if p.is_file()))
    sdk_readme = repo_root / "sdk" / "README.md"
    if sdk_readme.is_file():
        files.append(sdk_readme)
    return files


def _status_doc_paths(repo_root: Path) -> list[str]:
    """Return mandatory STATUS_DOCS plus every top-level docs/*.md page except docs/glossary.md."""
    paths = list(STATUS_DOCS)
    seen = set(paths)
    docs_dir = repo_root / "docs"
    if docs_dir.is_dir():
        for page in sorted(docs_dir.glob("*.md")):
            if not page.is_file() or page.name == "glossary.md":
                continue
            rel = page.relative_to(repo_root).as_posix()
            if rel not in seen:
                paths.append(rel)
                seen.add(rel)
    return paths


def _check_status_blocks(
    repo_root: Path,
    md_files: list[Path],
    latest_version: str | None,
    require_bench_disclosure: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    if latest_version is None:
        findings.append(
            Finding("STATUS_VERSION_DRIFT", "CHANGELOG.md", 1, "missing released version heading [X.Y.Z]"),
        )
        return findings

    version_tag = f"v{latest_version}"
    unreleased_re = re.compile(
        UNRELEASED_VERSION_TEMPLATE.format(version=re.escape(latest_version)),
        re.IGNORECASE,
    )
    for rel in _status_doc_paths(repo_root):
        path = repo_root / rel
        if not path.is_file():
            findings.append(Finding("MISSING_DOC", rel, 1, f"expected documentation file {rel} is missing"))
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        # A supported-version table or a historical bytecode tag cannot satisfy the banner.
        status_idx = next(
            (
                i
                for i, line in enumerate(lines[:25], 1)
                if re.search(r"\brelease\s+`?v\d|\*\*Network boundary", line, re.I)
            ),
            1,
        )
        end = next((i for i in range(status_idx, len(lines)) if not lines[i].strip()), len(lines))
        head_block = " ".join(lines[status_idx - 1 : end])
        version = re.search(rf"\bv{STATUS_VERSION}", head_block)
        if not version or version[0] != version_tag:
            findings.append(
                Finding(
                    "STATUS_VERSION_DRIFT",
                    rel,
                    status_idx,
                    f"status block does not reference latest release {version_tag}",
                ),
            )
        if require_bench_disclosure:
            lowered = head_block.lower()
            warning = re.search(r"\b(?:do not|no mainnet use)\b[^.!?;]*\breal funds\b", lowered)
            if "local test bench only" not in lowered or not warning:
                findings.append(
                    Finding(
                        "STATUS_BENCH_DISCLOSURE",
                        rel,
                        status_idx,
                        "status block must disclose 'local test bench only' and 'real funds' warning",
                    ),
                )

    glossary = repo_root / "docs/glossary.md"
    if glossary.is_file():
        g_lines = glossary.read_text(encoding="utf-8").splitlines()
        for idx, line in enumerate(g_lines, start=1):
            if line.strip() == "### Reference implementation":
                window = "\n".join(g_lines[idx - 1 : idx + 5])
                if version_tag not in window:
                    findings.append(
                        Finding(
                            "STATUS_VERSION_DRIFT",
                            "docs/glossary.md",
                            idx,
                            f"Reference implementation entry does not reference {version_tag}",
                        ),
                    )
                break

    for path in md_files:
        rel = path.relative_to(repo_root).as_posix()
        if rel == "CHANGELOG.md":
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        for idx, line in _strip_fences(lines):
            for pattern in (STATUS_PHRASE_VERSION_RE, STATUS_SECTION_VERSION_RE):
                for match in pattern.finditer(line):
                    found_version = next(group for group in match.groups() if group is not None)
                    if found_version != latest_version:
                        findings.append(
                            Finding(
                                "STATUS_VERSION_DRIFT",
                                rel,
                                idx,
                                f"stale v{found_version} status statement found (expected {version_tag})",
                            ),
                        )
            if unreleased_re.search(line):
                findings.append(
                    Finding(
                        "UNRELEASED_CURRENT_VERSION",
                        rel,
                        idx,
                        f"latest release {version_tag} is described as unreleased",
                    ),
                )

    return findings


def _check_links_and_spec_refs(repo_root: Path, md_files: list[Path]) -> list[Finding]:
    findings: list[Finding] = []
    heading_cache: dict[Path, set[str]] = {}
    root_resolved = repo_root.resolve()

    for path in md_files:
        rel = path.relative_to(repo_root).as_posix()
        lines = path.read_text(encoding="utf-8").splitlines()
        for line_no, raw_line in _strip_fences(lines):
            clean_line = _strip_inline_code(raw_line)
            for match in LINK_RE.finditer(clean_line):
                target = match.group(1)
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                if target.startswith("#"):
                    target_path = path
                    anchor = target[1:]
                else:
                    file_part, _, anchor = target.partition("#")
                    target_path = (path.parent / file_part).resolve()
                    try:
                        target_path.relative_to(root_resolved)
                    except ValueError:
                        findings.append(
                            Finding("BROKEN_LINK", rel, line_no, f"link escapes repository root: {target}"),
                        )
                        continue
                    if not target_path.exists():
                        findings.append(Finding("BROKEN_LINK", rel, line_no, f"missing link target: {target}"))
                        continue
                if anchor and target_path.is_file() and target_path.suffix == ".md":
                    if target_path not in heading_cache:
                        heading_cache[target_path] = _collect_headings(target_path)
                    if anchor not in heading_cache[target_path]:
                        findings.append(
                            Finding("BROKEN_ANCHOR", rel, line_no, f"missing anchor #{anchor} in {target}"),
                        )

            if not HEADING_RE.match(raw_line):
                spec_scan_line = _strip_links_for_spec_scan(clean_line)
                for spec_match in SPEC_REF_RE.finditer(spec_scan_line):
                    findings.append(
                        Finding(
                            "UNLINKED_SPEC_REF",
                            rel,
                            line_no,
                            f"unlinked specification reference {spec_match.group(0)}",
                        ),
                    )

    return findings


def _check_glossary(repo_root: Path) -> list[Finding]:
    rel = "docs/glossary.md"
    path = repo_root / rel
    if not path.is_file():
        return [Finding("MISSING_DOC", rel, 1, "expected glossary")]
    findings: list[Finding] = []
    letter = ""
    seen: set[str] = set()
    for line_no, line in _strip_fences(path.read_text(encoding="utf-8").splitlines()):
        match = HEADING_RE.match(line)
        if not match or (line_no == 1 and line == "# Glossary"):
            continue
        level, title = match.groups()
        title = title.strip().casefold()
        if level == "##" and re.fullmatch("[a-z]", title):
            letter = title
        elif level != "###" or len(title) < 2 or title[:1] != letter:
            findings.append(Finding("GLOSSARY_STRUCTURE", rel, line_no, "expected a letter section or matching term"))
        if title in seen:
            findings.append(Finding("GLOSSARY_STRUCTURE", rel, line_no, "duplicate glossary heading"))
        seen.add(title)
    return findings


def _check_leaks(repo_root: Path, md_files: list[Path]) -> list[Finding]:
    findings: list[Finding] = []
    scan_paths = list(md_files)
    workflows_dir = repo_root / ".github/workflows"
    if workflows_dir.is_dir():
        workflows = (p for p in workflows_dir.iterdir() if p.is_file() and p.suffix in (".yml", ".yaml"))
        scan_paths.extend(sorted(workflows))
    tools_dir = repo_root / ".github/tools"
    if tools_dir.is_dir():
        for py_file in sorted(tools_dir.glob("*.py")):
            if py_file.name != "test_check_docs_consistency.py":
                scan_paths.append(py_file)

    for path in scan_paths:
        rel = path.relative_to(repo_root).as_posix()
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if rel == "README.md" and line == ATTRIBUTION:
                continue
            if path.suffix in (".md", ".yml", ".yaml") and PROSE_LEAK_RE.search(line):
                findings.append(Finding("FORBIDDEN_INTERNAL_LEAK", rel, line_no, "private path or review reference"))
            for label, pattern in LEAK_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        Finding(
                            "FORBIDDEN_INTERNAL_LEAK",
                            rel,
                            line_no,
                            f"forbidden {label} matched ({pattern.pattern})",
                        ),
                    )
    return findings


def _check_factual_regressions(repo_root: Path) -> list[Finding]:
    findings: list[Finding] = []

    three_only_patterns: tuple[tuple[str, re.Pattern[str]], ...] = (
        (
            "fourth key presented only as post-creation addition",
            re.compile(r"add a fourth key as a spare after creation", re.IGNORECASE),
        ),
        (
            "fourth key presented only as post-creation addition",
            re.compile(r"add a fourth classical key after creating", re.IGNORECASE),
        ),
        ("three-only creation instruction", re.compile(r"Choose three supported keys\.")),
        ("three-only key choice heading", re.compile(r"How should I choose my three keys\?")),
        ("three-only creation claim", re.compile(r"An account starts with three keys and can add", re.I)),
        ("birth conflated with ADD", re.compile(r"fourth slot never activates without two valid current", re.I)),
    )
    for rel in ("README.md", "docs/overview.md", "docs/faq.md", "docs/concepts.md", "docs/primitives.md"):
        path = repo_root / rel
        if not path.is_file():
            continue
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            for desc, pattern in three_only_patterns:
                if pattern.search(line):
                    findings.append(Finding("FACTUAL_REGRESSION", rel, line_no, desc))

    spec_part_1 = repo_root / "docs/spec/spec-part-01.md"
    if spec_part_1.is_file():
        lines = spec_part_1.read_text(encoding="utf-8").splitlines()
        in_requirements = False
        section_lines = []
        section_line = 1
        for line_no, line in _strip_fences(lines):
            if HEADING_RE.match(line):
                if in_requirements:
                    break
                in_requirements = line.strip() == "### 1.2 Requirements"
                if in_requirements:
                    section_line = line_no
            elif in_requirements:
                section_lines.append(line)
        items = re.split(r"^\d+\.\s+", "\n".join(section_lines), flags=re.M)[1:]
        required = (
            r"\b(?:3|three) or (?:4|four) seats?\b.*?\bat creation\b",
            r"\b(?:creation|birth) proof\b",
            r"(?:\bafter creation\b.*\bADD\b|\bADD\b.*\blater\b)",
            r"\b(?:two|2) (?:valid |current |classical )*(?:votes|signatures)\b",
            r"\bincoming (?:possession )?proof\b",
        )
        if not any(all(re.search(rule, " ".join(item.split())) for rule in required) for item in items):
            findings.append(
                Finding(
                    "FACTUAL_REGRESSION",
                    "docs/spec/spec-part-01.md",
                    section_line,
                    "§1.2 requirements must distinguish 4th key registration at creation vs ADD",
                ),
            )

    readme = repo_root / "README.md"
    if readme.is_file():
        r_text = readme.read_text(encoding="utf-8")
        r_lower = r_text.lower()
        if r_text.splitlines().count(ATTRIBUTION) != 1:
            findings.append(Finding("README_MANDATORY_DISCLOSURE", "README.md", 1, "expected one attribution line"))
        if "immediately" not in r_lower or "updateandspend" not in r_lower:
            findings.append(
                Finding(
                    "FACTUAL_REGRESSION",
                    "README.md",
                    1,
                    "README must state both immediate and deferred (updateAndSpend) delivery choices",
                ),
            )
        if "single compromise domain" not in r_lower and "one compromise domain" not in r_lower:
            findings.append(
                Finding(
                    "FACTUAL_REGRESSION",
                    "README.md",
                    1,
                    "README must state correlated daily keys on one device/sync account form one compromise domain",
                ),
            )
        if "single device cannot drain" in r_lower:
            findings.append(
                Finding(
                    "FACTUAL_REGRESSION",
                    "README.md",
                    1,
                    "unqualified 'single device cannot drain' claim violates correlated-key boundary",
                ),
            )
        if "a+b" not in r_lower or "c+d" not in r_lower:
            findings.append(
                Finding(
                    "README_MANDATORY_DISCLOSURE",
                    "README.md",
                    1,
                    "README must include the concrete A+B (daily) and C+D (independent exit) explanation",
                ),
            )
        for token in README_REQUIRED_TOKENS:
            if token not in r_text:
                findings.append(
                    Finding(
                        "README_MANDATORY_DISCLOSURE",
                        "README.md",
                        1,
                        f"README missing required disclosure or navigation token: {token}",
                    ),
                )

    for rel in ("README.md", "docs/overview.md", "docs/client-guidance.md", "docs/recovery-walkthrough.md"):
        page = repo_root / rel
        if page.is_file():
            lines = _strip_fences(page.read_text(encoding="utf-8").splitlines())
            text = " ".join(line.lower() for _, line in lines)
            full_chain_scan = re.search(r"\bfull[- ]chain\s+(?:`topic0`|topic0)\s+scan\b", text)
            if "account address" not in text or "birthsegment" not in text or not full_chain_scan:
                findings.append(
                    Finding(
                        "FACTUAL_REGRESSION",
                        rel,
                        1,
                        "explain recovery with a known locator and full-chain topic0 discovery",
                    )
                )

    for rel in ("README.md", "docs/multichain.md", "docs/faq.md"):
        path = repo_root / rel
        if not path.is_file():
            continue
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if "from chain data alone" in line.lower() and (
                "address" not in line.lower() and "birthsegment" not in line.lower() and "creation" not in line.lower()
            ):
                findings.append(
                    Finding(
                        "FACTUAL_REGRESSION",
                        rel,
                        line_no,
                        "unqualified 'from chain data alone' omits address/creation-data precondition",
                    ),
                )

    return findings


def _check_author_voice(repo_root: Path, md_files: list[Path]) -> list[Finding]:
    """Enforce impersonal third-person voice across public markdown prose."""
    findings: list[Finding] = []
    for path in md_files:
        rel = path.relative_to(repo_root).as_posix()
        lines = path.read_text(encoding="utf-8").splitlines()
        for line_no, raw_line in _strip_fences(lines):
            clean = _strip_inline_code(raw_line)
            clean = MARKDOWN_LINK_TEXT_RE.sub(r"\1", clean)
            clean = URL_RE.sub(" ", clean)
            for match in AUTHOR_VOICE_RE.finditer(clean):
                findings.append(
                    Finding(
                        "AUTHOR_VOICE",
                        rel,
                        line_no,
                        f"first-person plural voice '{match.group(0)}' violates impersonal documentation style",
                    ),
                )
    return findings


def _markdown_prose_blocks(lines: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Keep soft wraps together while preserving Markdown block boundaries and line numbers."""
    blocks: list[tuple[int, str]] = []
    start = previous = 0
    paragraph: list[str] = []
    for line_no, raw_line in lines:
        line = raw_line.strip()
        standalone = bool(MARKDOWN_STANDALONE_LINE_RE.match(line))
        starts_item = bool(MARKDOWN_LIST_ITEM_RE.match(line))
        if paragraph and (line_no != previous + 1 or not line or standalone or starts_item):
            blocks.append((start, "\n".join(paragraph)))
            paragraph.clear()
        if standalone:
            blocks.append((line_no, line))
        elif line:
            if not paragraph:
                start = line_no
            paragraph.append(line)
        previous = line_no
    if paragraph:
        blocks.append((start, "\n".join(paragraph)))
    return blocks


def _stale_upgrade_lines(lines: list[tuple[int, str]], rel: str) -> set[int]:
    def link_label(link: re.Match[str]) -> str:
        label, target = link.groups()
        if UPGRADE_BARE_SECTION_RE.fullmatch(label):
            target_page = target.split("#", 1)[0] or rel
            if not target_page.endswith("spec-part-03.md"):
                return "\n" * link[0].count("\n")
        return label + "\n" * (link[0].count("\n") - label.count("\n"))

    stale: set[int] = set()
    for line_no, paragraph in _markdown_prose_blocks(lines):
        # Link labels and state identifiers are prose. Retain the source line count when stripping markup.
        prose = MARKDOWN_LINK_TEXT_RE.sub(link_label, paragraph)
        prose = MARKDOWN_EMPHASIS_RE.sub("", prose)
        for match in UPGRADE_STALE_RE.finditer(prose):
            if UPGRADE_UNRELATED_SUBJECT_RE.search(prose[:match.start()]):
                continue
            if UPGRADE_ACCOUNT_STATE_RE.search(match[0]):
                before = re.split(r"[.!?;](?:\s|$)", prose[:match.start()])[-1]
                after = re.split(r"[.!?;](?:\s|$)", prose[match.end():], maxsplit=1)[0]
                if UPGRADE_ACCOUNT_SCOPE_RE.search(before) or UPGRADE_ACCOUNT_SCOPE_RE.search(after):
                    continue
            stale.add(line_no + prose.count("\n", 0, match.start()))
    return stale


def _check_stale_claims(repo_root: Path, md_files: list[Path], latest_version: str | None) -> list[Finding]:
    """Fail closed on retired claims that contradict the current tree, outside fenced code blocks."""
    findings: list[Finding] = []
    sdk_claims = SDK_STALE_CLAIMS if (repo_root / SDK_PACKAGE_PATH).is_file() else ()
    for path in md_files:
        rel = path.relative_to(repo_root).as_posix()
        lines = _strip_fences(path.read_text(encoding="utf-8").splitlines())
        active_claims = [(desc, pattern) for desc, pattern, exempt in STALE_CLAIMS if rel not in exempt]
        upgrade_lines = (
            _stale_upgrade_lines(lines, rel)
            if any(pattern is UPGRADE_STALE_RE for _, pattern in active_claims)
            else set()
        )
        historical_evidence = False
        for line_no, line in lines:
            if rel == "docs/evidence.md" and re.match(r"^#{1,2}\s", line):
                historical_evidence = bool(HISTORICAL_EVIDENCE_HEADING_RE.match(line))
            for desc, pattern in active_claims:
                if pattern is GLAUX_CHECKS_INITCODE_STALE_RE and historical_evidence:
                    continue
                matched = line_no in upgrade_lines if pattern is UPGRADE_STALE_RE else pattern.search(line)
                if matched:
                    findings.append(Finding("STALE_CLAIM", rel, line_no, desc))
            if rel == "CHANGELOG.md" or not sdk_claims:
                continue
            prose = MARKDOWN_LINK_TEXT_RE.sub(r"\1", line) if "](" in line else line
            for desc, pattern in sdk_claims:
                for match in pattern.finditer(prose):
                    history = SDK_PAST_RELEASE_RE.match(prose, match.end())
                    if history and history[1] != latest_version:
                        continue
                    findings.append(Finding("STALE_CLAIM", rel, line_no, desc))
                    break
    return findings


def _check_code_paths(repo_root: Path, md_files: list[Path]) -> list[Finding]:
    """Verify every backticked repository file path in prose exists under repo_root."""
    findings: list[Finding] = []
    root_resolved = repo_root.resolve()
    for path in md_files:
        rel = path.relative_to(repo_root).as_posix()
        lines = path.read_text(encoding="utf-8").splitlines()
        for line_no, raw_line in _strip_fences(lines):
            for span in CODE_SPAN_RE.finditer(raw_line):
                token = span.group(2).strip()
                for match in CODE_PATH_RE.finditer(token):
                    target_rel = match.group(1)
                    target = (repo_root / target_rel).resolve()
                    if rel == "sdk/README.md" and not target.is_file():
                        target = (path.parent / target_rel).resolve()
                    try:
                        target.relative_to(root_resolved)
                    except ValueError:
                        findings.append(
                            Finding(
                                "BROKEN_CODE_PATH",
                                rel,
                                line_no,
                                f"code path escapes repository root: {target_rel}",
                            )
                        )
                        continue
                    if not target.is_file():
                        findings.append(
                            Finding(
                                "BROKEN_CODE_PATH",
                                rel,
                                line_no,
                                f"referenced repository path does not exist: {target_rel}",
                            )
                        )
    return findings


def _extract_no_match_filters(lines: list[str]) -> list[tuple[str, str]]:
    filters: list[tuple[str, str]] = []
    for line in lines:
        if line.lstrip().startswith("#"):
            continue
        for match in CI_NO_MATCH_RE.finditer(line):
            value = next(g for g in match.groups()[1:] if g is not None)
            filters.append((match.group(1), value))
    return filters


def _fenced_code_lines(lines: list[str]) -> list[str]:
    out: list[str] = []
    fence: str | None = None
    for line in lines:
        stripped = line.lstrip()
        if fence is None:
            if stripped.startswith("```") or stripped.startswith("~~~"):
                fence = stripped[:3]
        elif stripped.startswith(fence):
            fence = None
        else:
            out.append(line)
    return out


def _check_ci_doc_sync(repo_root: Path) -> list[Finding]:
    """Verify BUILDING.md and .github/workflows/ci.yml stay aligned on forge test exclusion filters."""
    building = repo_root / "BUILDING.md"
    ci_yml = repo_root / ".github/workflows/ci.yml"
    if not building.is_file() or not ci_yml.is_file():
        return []
    ci_filters = _extract_no_match_filters(ci_yml.read_text(encoding="utf-8").splitlines())
    doc_filters = _extract_no_match_filters(_fenced_code_lines(building.read_text(encoding="utf-8").splitlines()))
    if doc_filters != ci_filters:
        return [
            Finding(
                "CI_DOC_DRIFT",
                "BUILDING.md",
                1,
                "BUILDING.md forge test --no-match-* exclusion filters differ from .github/workflows/ci.yml",
            )
        ]
    return []


def check_repo(repo_root: Path) -> list[Finding]:
    """Run all documentation consistency checks on repo_root."""
    root = repo_root.resolve()
    latest_version = _latest_changelog_version(root)
    require_bench = _has_non_canonical_lock(root)
    md_files = _markdown_files(root)

    findings: list[Finding] = []
    findings.extend(_check_status_blocks(root, md_files, latest_version, require_bench))
    findings.extend(_check_glossary(root))
    findings.extend(_check_links_and_spec_refs(root, md_files))
    findings.extend(_check_code_paths(root, md_files))
    findings.extend(_check_ci_doc_sync(root))
    findings.extend(_check_leaks(root, md_files))
    findings.extend(_check_author_voice(root, md_files))
    findings.extend(_check_factual_regressions(root))
    findings.extend(_check_stale_claims(root, md_files, latest_version))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify public documentation consistency and boundaries.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Path to the repository root",
    )
    args = parser.parse_args(argv)
    findings = check_repo(args.root)
    for finding in findings:
        print(finding.format(), file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
