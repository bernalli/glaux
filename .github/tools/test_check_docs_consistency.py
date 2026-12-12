"""Unit and mutation tests for the documentation consistency gate."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import check_docs_consistency as gate

REPO_ROOT = Path(__file__).resolve().parents[2]


def _write_clean_fixture(root: Path) -> None:
    """Create a minimal repository fixture that passes every check cleanly."""
    (root / "docs" / "spec").mkdir(parents=True)
    (root / "CHANGELOG.md").write_text(
        "# Changelog\n\n## [0.1.1] - 2026-12-03\n\n"
        "Aligned [Specification §5.1](docs/spec/spec-part-01.md#12-requirements).\n",
        encoding="utf-8",
    )
    (root / "codehash.lock").write_text(
        json.dumps({"contracts": [{"name": "GlauxAccount", "canonical": False}]}),
        encoding="utf-8",
    )
    for extra in ("BUILDING.md", "CONTRIBUTING.md"):
        (root / extra).write_text(f"# {extra}\n", encoding="utf-8")

    readme_lines = [
        "# glaux",
        "",
        "## Status",
        "",
        "Release `v0.1.1` runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH`); do not use real funds.",
        "CI excludes 543 Prague and 618 Osaka methods.",
        "",
        "Everyday pair A+B and independent exit pair C+D share equal authority.",
        "Two keys usable from one unlocked device form a single compromise domain.",
        "Changes deliver immediately or deferred via `updateAndSpend`.",
        "Given the account address or `BirthSegment`, recovery rebuilds state.",
        "",
        "- [BUILDING.md](BUILDING.md)",
        "- [CONTRIBUTING.md](CONTRIBUTING.md)",
        "- [SECURITY.md](SECURITY.md)",
        "- [docs/licences.md](docs/licences.md)",
        "- [docs/threat-model.md](docs/threat-model.md)",
        "- [docs/recovery-walkthrough.md](docs/recovery-walkthrough.md)",
        "- [docs/evidence.md](docs/evidence.md)",
        "- [docs/client-guidance.md](docs/client-guidance.md)",
        "- [docs/comparison.md](docs/comparison.md)",
        "- [docs/milestones.md](docs/milestones.md)",
        "- [docs/faq.md](docs/faq.md)",
        "",
        "Contact: glaux-eth@protonmail.com — Author: [@bernalli](https://github.com/bernalli)",
        gate.ATTRIBUTION,
    ]
    (root / "README.md").write_text("\n".join(readme_lines) + "\n", encoding="utf-8")

    status_header = (
        "# Doc\n\n"
        "Release `v0.1.1` runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH`); do not use real funds.\n"
    )
    for rel in gate.STATUS_DOCS:
        if rel == "README.md":
            continue
        (root / rel).write_text(status_header, encoding="utf-8")

    for rel in ("README.md", "docs/overview.md", "docs/client-guidance.md", "docs/recovery-walkthrough.md"):
        with (root / rel).open("a", encoding="utf-8") as page:
            page.write("Without the account address or BirthSegment, discovery requires a full-chain topic0 scan.\n")
    (root / "docs/licences.md").write_text(status_header + "\nMIT.\n", encoding="utf-8")
    (root / "docs/glossary.md").write_text(
        "# Glossary\n\n## R\n\n### Reference implementation\n\nLocal test bench only at `v0.1.1`.\n",
        encoding="utf-8",
    )
    spec_lines = ["# Part 01", "", "### 1.2 Requirements", ""]
    spec_lines.append(
        "2. 3 or 4 seats at creation, each with a birth proof. Use `ADD` later with two signatures and incoming proof."
    )
    (root / "docs/spec/spec-part-01.md").write_text("\n".join(spec_lines) + "\n", encoding="utf-8")


class DocsConsistencyGateTests(unittest.TestCase):
    def test_clean_fixture_passes_with_zero_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            self.assertEqual(gate.check_repo(root), [])

    def test_rejects_stale_version_in_status_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "docs/faq.md").write_text(
                "# FAQ\n\nRelease `v0.1.0` runs in the local test bench only; do not use real funds.\n",
                encoding="utf-8",
            )
            codes = {f.code for f in gate.check_repo(root)}
            self.assertIn("STATUS_VERSION_DRIFT", codes)

    def test_rejects_missing_test_bench_disclosure_when_non_canonical(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "docs/overview.md").write_text(
                "# Overview\n\nRelease `v0.1.1` is ready.\n",
                encoding="utf-8",
            )
            codes = {f.code for f in gate.check_repo(root)}
            self.assertIn("STATUS_BENCH_DISCLOSURE", codes)

    def test_rejects_broken_relative_link_and_broken_anchor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "docs/faq.md").write_text(
                (root / "docs/faq.md").read_text(encoding="utf-8")
                + "\nSee [missing](no-such-file.md) and [bad anchor](overview.md#nope).\n",
                encoding="utf-8",
            )
            codes = {f.code for f in gate.check_repo(root)}
            self.assertIn("BROKEN_LINK", codes)
            self.assertIn("BROKEN_ANCHOR", codes)

    def test_rejects_unlinked_spec_ref_outside_code_but_allows_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "docs/overview.md").write_text(
                (root / "docs/overview.md").read_text(encoding="utf-8")
                + "\nInline `§5.1` is ok.\n\n```text\n§5.2\n```\n",
                encoding="utf-8",
            )
            self.assertEqual(gate.check_repo(root), [])

            (root / "docs/overview.md").write_text(
                (root / "docs/overview.md").read_text(encoding="utf-8") + "\nSee §5.3 for details.\n",
                encoding="utf-8",
            )
            codes = {f.code for f in gate.check_repo(root)}
            self.assertIn("UNLINKED_SPEC_REF", codes)

    def test_rejects_forbidden_internal_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            leaked_decision = "D-" + "123"
            leaked_id = "ADR-" + "0003"
            (root / "docs/overview.md").write_text(
                (root / "docs/overview.md").read_text(encoding="utf-8")
                + f"\nHistory: {leaked_decision} and {leaked_id}.\n",
                encoding="utf-8",
            )
            leaks = [f for f in gate.check_repo(root) if f.code == "FORBIDDEN_INTERNAL_LEAK"]
            self.assertGreaterEqual(len(leaks), 2)

    def test_rejects_three_only_creation_regression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "docs/faq.md").write_text(
                (root / "docs/faq.md").read_text(encoding="utf-8") + "\n### How should I choose my three keys?\n",
                encoding="utf-8",
            )
            codes = {f.code for f in gate.check_repo(root)}
            self.assertIn("FACTUAL_REGRESSION", codes)

    def test_rejects_unqualified_chain_data_alone_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "docs/multichain.md").write_text(
                (root / "docs/multichain.md").read_text(encoding="utf-8")
                + "\nAny client can recover the account state from chain data alone.\n",
                encoding="utf-8",
            )
            codes = {f.code for f in gate.check_repo(root)}
            self.assertIn("FACTUAL_REGRESSION", codes)

    def test_rejects_missing_mandatory_readme_disclosure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            readme = (root / "README.md").read_text(encoding="utf-8").replace("COLD_HASH", "LOCAL_HASH")
            (root / "README.md").write_text(readme, encoding="utf-8")
            codes = {f.code for f in gate.check_repo(root)}
            self.assertIn("README_MANDATORY_DISCLOSURE", codes)

    def test_code_labels_are_links_but_examples_are_not(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            page = root / "example.md"
            page.write_text(
                "# A_heading\n[`anchor`](#a_heading) and [`bad`](#L1-L2)\n"
                "[`path`](missing.md) and `[example](absent.md)`\n"
            )
            self.assertEqual(
                [(f.code, f.line) for f in gate._check_links_and_spec_refs(root, [page])],
                [("BROKEN_ANCHOR", 2), ("BROKEN_LINK", 3)],
            )

    def test_heading_ids_keep_code_underscores_and_avoid_slug_collisions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "anchors.md"
            page.write_text("# _Text_ and `__init__`\n# X\n# X-1\n# X\n")
            self.assertEqual(gate._collect_headings(page), {"text-and-__init__", "x", "x-1", "x-2"})

    def test_rejects_each_internal_id_and_private_process_marker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            page = root / "public.md"
            for leak in (
                "D-" + "1",
                "F-" + "7",
                "ADR-" + "42",
                "F-SEC" + "3",
                "review_" + "pack",
                "/".join(("", "Users", "example", "project")),
                "/home/" + "example/project",
                f"{gate._AI_NAMES[2]} reviewed the release",
            ):
                with self.subTest(leak=leak):
                    page.write_text(leak)
                    self.assertTrue(gate._check_leaks(root, [page]))
            workflow = root / ".github/workflows/ci.yml"
            workflow.parent.mkdir(parents=True)
            workflow.write_text(f"# {gate._AI_NAMES[3]} reviewed this job")
            self.assertTrue(any(f.path.endswith("ci.yml") for f in gate._check_leaks(root, [])))

    def test_leak_scan_covers_every_workflow_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workflows = root / ".github/workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text("name: CI\n")
            (workflows / "release.yaml").write_text("# " + "Clau" + "de drafted this job\n")
            (workflows / "notes.txt").write_text("Co" + "dex\n")
            self.assertEqual({f.path for f in gate._check_leaks(root, [])}, {".github/workflows/release.yaml"})

    def test_recovery_entry_points_explain_unknown_address_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            for rel in ("README.md", "docs/overview.md", "docs/client-guidance.md", "docs/recovery-walkthrough.md"):
                page = root / rel
                original = page.read_text()
                for claim in ("indexed key lookup", "address-filtered topic0 scan"):
                    with self.subTest(page=rel, claim=claim):
                        page.write_text(original.replace("full-chain topic0 scan", claim))
                        findings = gate._check_factual_regressions(root)
                        self.assertEqual([(f.path, f.code) for f in findings], [(rel, "FACTUAL_REGRESSION")])
                page.write_text(original)

    def test_attribution_is_allowed_once_and_only_in_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            readme = root / "README.md"
            clean = readme.read_text()
            credit = gate.ATTRIBUTION
            for content in (clean + credit, clean.replace(credit, "")):
                readme.write_text(content)
                self.assertTrue(any(f.path == "README.md" for f in gate.check_repo(root)))
            readme.write_text(clean)
            other = root / "CHANGELOG.md"
            other.write_text(other.read_text() + credit)
            self.assertTrue(gate._check_leaks(root, [other]))

    def test_glossary_requires_letter_sections_and_unique_matching_terms(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            page = root / "docs/glossary.md"
            clean = page.read_text()
            for extra in (
                "## R",
                "### I",
                "## Key slot",
                "### Reference implementation",
                "### Key slot",
                "#### Recovery",
                "## K\n### Key slot\n### KEY SLOT",
            ):
                with self.subTest(extra=extra):
                    page.write_text(clean + "\n" + extra + "\n")
                    self.assertTrue(any(f.code == "GLOSSARY_STRUCTURE" for f in gate.check_repo(root)))

    def test_fourth_key_rule_must_be_in_the_seat_requirement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            page = root / "docs/spec/spec-part-01.md"
            clean = page.read_text()
            self.assertFalse(gate._check_factual_regressions(root))
            page.write_text("\n" * 60 + clean.replace("2. 3 or 4", "4. 3 or 4").replace("Use `ADD`", "\n   Use `ADD`"))
            self.assertFalse(gate._check_factual_regressions(root))
            for bad in (
                clean.replace("3 or 4", "3"),
                clean.replace("`ADD`", "addition"),
                clean.replace("two signatures", "one signature"),
                clean.replace("incoming proof", "approval"),
                clean.replace("birth proof", "vote"),
                clean.replace("later", "at birth"),
            ):
                page.write_text(bad + "\n3. ADD after creation.\n")
                self.assertTrue(any(f.path.endswith("spec-part-01.md") for f in gate.check_repo(root)))

    def test_creation_and_add_claims_in_concepts_and_primitives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            for name, claim in (
                ("concepts", "An account starts with three keys and can add a fourth."),
                ("primitives", "The fourth slot never activates without two valid current signatures."),
            ):
                page = root / f"docs/{name}.md"
                page.write_text(page.read_text() + claim)
                self.assertTrue(any(f.path == f"docs/{name}.md" for f in gate._check_factual_regressions(root)))

    def test_missing_glossary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "docs/glossary.md").unlink()
            self.assertTrue(
                any(f.path == "docs/glossary.md" and f.code == "MISSING_DOC" for f in gate.check_repo(root))
            )

    def test_status_warning_requires_a_prohibition(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            policy = root / "SECURITY.md"
            policy.write_text(policy.read_text().replace("do not use real funds", "use real funds"))
            self.assertTrue(any(f.code == "STATUS_BENCH_DISCLOSURE" for f in gate.check_repo(root)))

    def test_security_banner_is_independent_of_supported_version_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            policy = root / "SECURITY.md"
            policy.write_text(
                "Release `v0.1.0` (same contracts) is ready.\n\n"
                "| `v0.1.1` | local test bench only, do not use real funds | Yes |\n"
            )
            self.assertEqual(
                {f.code for f in gate.check_repo(root) if f.path == "SECURITY.md"},
                {"STATUS_VERSION_DRIFT", "STATUS_BENCH_DISCLOSURE"},
            )

    def test_rejects_first_person_plural_author_voice_in_prose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            for phrase in (
                "We designed glaux.",
                "To our knowledge, no other account.",
                "The choice is ours.",
                "We do this ourselves.",
            ):
                with self.subTest(phrase=phrase):
                    page = root / "docs/whitepaper.md"
                    base = (
                        "# Whitepaper\n\n"
                        "Release `v0.1.1` runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH`); "
                        "do not use real funds.\n"
                    )
                    page.write_text(base + "\n" + phrase + "\n", encoding="utf-8")
                    codes = {f.code for f in gate.check_repo(root) if f.path == "docs/whitepaper.md"}
                    self.assertIn("AUTHOR_VOICE", codes)

    def test_allows_author_voice_tokens_inside_code_and_urls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            page = root / "docs/whitepaper.md"
            page.write_text(
                page.read_text(encoding="utf-8")
                + "\nInline `we` and `our` are allowed, as is [guide](https://example.com/our-we-page) "
                + "and https://example.com/ourselves.\n\n```text\nWe and our inside a code fence.\n```\n",
                encoding="utf-8",
            )
            self.assertEqual(gate.check_repo(root), [])

    def test_rejects_stale_prior_release_phrase_dynamically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "CHANGELOG.md").write_text(
                "# Changelog\n\n## [0.1.2] - 2026-12-06\n\nRelease notes.\n",
                encoding="utf-8",
            )
            for rel in gate.STATUS_DOCS:
                p = root / rel
                p.write_text(p.read_text(encoding="utf-8").replace("v0.1.1", "v0.1.2"), encoding="utf-8")
            glossary = root / "docs/glossary.md"
            glossary.write_text(glossary.read_text(encoding="utf-8").replace("v0.1.1", "v0.1.2"), encoding="utf-8")
            self.assertEqual(gate.check_repo(root), [])

            faq = root / "docs/faq.md"
            faq.write_text(
                faq.read_text(encoding="utf-8") + "\nRelease `v0.1.1` runs in the local test bench only.\n",
                encoding="utf-8",
            )
            findings = [f for f in gate.check_repo(root) if f.path == "docs/faq.md"]
            self.assertTrue(any(f.code == "STATUS_VERSION_DRIFT" and "v0.1.1" in f.message for f in findings))

            comparison = root / "docs/comparison.md"
            comparison.write_text(
                comparison.read_text(encoding="utf-8")
                + "\n| **glaux** | Unaudited reference implementation (`v0.1.1`, local test bench only) |\n",
                encoding="utf-8",
            )
            findings = [f for f in gate.check_repo(root) if f.path == "docs/comparison.md"]
            self.assertTrue(any(f.code == "STATUS_VERSION_DRIFT" and "v0.1.1" in f.message for f in findings))

            for rel, line in (
                (
                    "docs/overview.md",
                    "Release `v0.1.1` (identical `src/` bytecode to `v0.1.0`) runs in the local test bench only.",
                ),
                (
                    "docs/client-guidance.md",
                    "Release `v0.1.1` (identical `src/` bytecode to `v0.1.0`) is unaudited and "
                    "runs in the local test bench only.",
                ),
            ):
                with self.subTest(rel=rel):
                    page = root / rel
                    page.write_text(page.read_text(encoding="utf-8") + "\n" + line + "\n", encoding="utf-8")
                    findings = [f for f in gate.check_repo(root) if f.path == rel]
                    self.assertTrue(
                        any(f.code == "STATUS_VERSION_DRIFT" and "v0.1.1" in f.message for f in findings),
                        f"expected STATUS_VERSION_DRIFT for {rel}",
                    )

    def test_auto_discovers_new_docs_status_banner_and_stale_phrase(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            extra = root / "docs/new-benchmark.md"
            extra.write_text(
                "# New benchmark\n\nRelease `v0.1.0` runs in the local test bench only; do not use real funds.\n",
                encoding="utf-8",
            )
            findings = [f for f in gate.check_repo(root) if f.path == "docs/new-benchmark.md"]
            self.assertTrue(any(f.code == "STATUS_VERSION_DRIFT" for f in findings))

            extra.write_text(
                "# New benchmark\n\nRelease `v0.1.1` runs in the local test bench only; do not use real funds.\n",
                encoding="utf-8",
            )
            self.assertEqual(gate.check_repo(root), [])

    def test_rejects_broken_backticked_repo_code_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "scripts/oracle").mkdir(parents=True)
            (root / "scripts/oracle/gen_vectors.py").write_text("# ok\n", encoding="utf-8")
            (root / "BUILDING.md").write_text(
                "# Building\n\nValid `scripts/oracle/gen_vectors.py`.\n"
                "Broken `scripts/oracle/parity_gate.py`.\n"
                "Inline command `pytest scripts/oracle/missing_inline.py`.\n\n"
                "```sh\n# `scripts/oracle/ignored_in_fence.py`\n```\n",
                encoding="utf-8",
            )
            findings = [f for f in gate.check_repo(root) if f.code == "BROKEN_CODE_PATH"]
            self.assertEqual([(f.path, f.line) for f in findings], [("BUILDING.md", 4), ("BUILDING.md", 5)])

    def test_rejects_building_ci_filter_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            wf = root / ".github/workflows"
            wf.mkdir(parents=True)
            (wf / "ci.yml").write_text(
                'name: CI\n# --no-match-path \'commented/out/*\'\n'
                'run: forge test --no-match-path="test/pqb/*" --no-match-contract \'^(A|B)$\'\n',
                encoding="utf-8",
            )
            (root / "BUILDING.md").write_text(
                "# Building\nProse mentions --no-match-test 'ignored'\n"
                "```sh\nforge test --no-match-path 'test/pqb/*' --no-match-contract '^(A|B)$'\n```\n",
                encoding="utf-8",
            )
            self.assertEqual(gate.check_repo(root), [])
            (root / "BUILDING.md").write_text(
                "# Building\n```sh\nforge test --no-match-path 'test/pqb/*' --no-match-contract '^(A)$'\n```\n",
                encoding="utf-8",
            )
            self.assertIn("CI_DOC_DRIFT", {f.code for f in gate.check_repo(root)})
            (wf / "ci.yml").write_text("name: CI\nrun: forge test\n", encoding="utf-8")
            self.assertIn("CI_DOC_DRIFT", {f.code for f in gate.check_repo(root)})

    def test_rejects_each_stale_claim(self) -> None:
        cases = (
            ("docs/faq.md", "Pre-creation sign-in via ERC-6492 is not yet tested end to end."),
            ("docs/client-guidance.md", "End-to-end ERC-6492 testing remains pending."),
            ("docs/threat-model.md", "The release includes Qualified account creation with fingerprints."),
            ("docs/post-quantum.md", "It covers qualified account creation with post-quantum fingerprints."),
            (
                "docs/overview.md",
                "`GlauxChecks` also rejects an SLH verifier address equal to the software P-256 verifier address.",
            ),
            (
                "docs/whitepaper.md",
                "`GlauxChecks` also refuses an SLH verifier address equal to the software P-256 verifier address.",
            ),
            ("docs/primitives.md", "`GlauxChecks` 18,121 B (initcode 18,403 B)."),
            ("docs/spec/spec-part-01.md", "`GlauxChecks` `18,121 B` / `18,403 B`."),
            ("docs/primitives.md", "`GlauxChecks` has an initcode of `18,428 B`."),
            ("docs/spec/spec-part-01.md", "`GlauxChecks` `18,121 B` / `18,428 B`."),
            ("docs/faq.md", "`GlauxChecks` initcode is `18,428 B`."),
            ("docs/faq.md", "The `GlauxChecks` initcode size is `18,428 B`."),
            ("docs/faq.md", "`GlauxChecks` initcode is now 18,428 bytes."),
            ("docs/faq.md", "`GlauxChecks` has `18,428 B` initcode."),
            ("docs/faq.md", "| `GlauxChecks` | `18,121 B` | `18,428 B` |"),
            ("docs/faq.md", "`GlauxChecks` initcode `18,428 B`. The applicable limit is `20,685 B`."),
            ("README.md", "`GlauxChecks` runtime 18,121 B, initcode 18,403 B."),
        )
        for rel, claim in cases:
            with self.subTest(rel=rel, claim=claim):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _write_clean_fixture(root)
                    page = root / rel
                    page.write_text(page.read_text(encoding="utf-8") + "\n" + claim + "\n", encoding="utf-8")
                    self.assertEqual([(f.code, f.path) for f in gate.check_repo(root)], [("STALE_CLAIM", rel)])

    def test_rejects_stale_upgrade_channel_claims(self) -> None:
        cases = (
            "The code-update channel, which is specified as future design.",
            "The code-update channel is a future design.",
            "The code-update channel is a future-only feature.",
            "The code upgrade channel is **inactive**.",
            "The upgrade channel is still off.",
            "`UPGRADED` remains reserved-zero.",
            "`UPGRADED` is still reserved to zero.",
            "The `UPGRADED` bit is reserved-zero.",
            "`§8` is not implemented.",
            "The code-update channel is\nnot yet implemented.",
            "The code-update\nchannel is still\nnot implemented.",
            "The code-update channel is specified but remains inactive.",
            "The implementation does not support the upgrade channel.",
            "This release does not implement core code updates.",
            "Code updates are not implemented.",
            "The code-update channel does not exist in this release.",
            "The code-update channel is not live.",
            "For the account API, the upgrade channel is inactive.",
            "There is no code-update channel.",
            "[Specification §8](spec/spec-part-01.md#12-requirements) is only a future design.",
            "The upgrade channel is not currently implemented.",
            "The upgrade channel is **not** yet available.",
            "The [upgrade channel](spec/spec-part-01.md#12-requirements) is inactive.",
            "Future-only upgrade channel.",
            "The core upgrade channel will ship in a future release.",
            "The code-update channel is planned for a future release.",
            "`SEL_UPGRADE` is marked as future design.",
            "The inactive code-update channel was excluded from the review.",
            "| Upgrade channel | Unimplemented |",
            "Routing for `UPGRADED` is absent.",
            "No module can run while it is clear (the code-update channel being off).",
            "The core upgrade channel has not shipped.",
            "Code updates have not been implemented.",
            "The upgrade channel has not yet been shipped.",
            "The code-update channel has been disabled.",
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            page = root / "docs/faq.md"
            base = page.read_text(encoding="utf-8") + "\n"
            for claim in cases:
                with self.subTest(claim=claim):
                    page.write_text(base + claim + "\n", encoding="utf-8")
                    findings = gate.check_repo(root)
                    self.assertEqual([(f.code, f.path, f.line) for f in findings], [
                        ("STALE_CLAIM", "docs/faq.md", base.count("\n") + 1),
                    ])

    def test_allows_upgrade_history_in_changelog_and_current_upgrade_docs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            changelog = root / "CHANGELOG.md"
            changelog.write_text(
                changelog.read_text(encoding="utf-8")
                + "\n## [0.1.0] - 2026-12-01\n\n"
                + "The code-update channel is inactive in `v0.1.0`. `UPGRADED` stays reserved-zero.\n",
                encoding="utf-8",
            )
            page = root / "docs/faq.md"
            page.write_text(
                page.read_text(encoding="utf-8")
                + "\nThe upgrade channel is implemented. `UPGRADED` is clear before activation.\n"
                + "The upgrade channel routes calls to the active core. External qualification remains pending.\n"
                + "`UPGRADED` and `MODE_PQ` are set together. Other flag bits remain reserved-zero.\n"
                + "On a newly initialized account, the upgrade channel is inactive "
                "until an authorized upgrade is delivered.\n"
                + "The code-update channel is off on the selected account (`UPGRADED` clear).\n"
                + "The core upgrade channel is off by default for new accounts.\n"
                + "The upgrade channel has been implemented.\n"
                + "The code-update channel has been off on this account since deployment.\n"
                + "The core upgrade channel is inactive on accounts that have not yet been upgraded.\n"
                + "For accounts awaiting an authorized upgrade, the code-update channel is inactive.\n"
                + "Dependency upgrades are disabled by default.\n"
                + "The Foundry dependency update channel is disabled in CI.\n"
                + "The module's update channel is disabled pending qualification.\n"
                + "\n- Upgrade channel\n* Future work on a new reserve algorithm.\n"
                + "\n1. Upgrade channel\n2. Future work on a new reserve algorithm.\n"
                + "\n## Upgrade channel\nFuture work on a new reserve algorithm.\n"
                + "\nThe upgrade channel\n```text\nis off.\n```\n"
                + "\n## 8. Cost measurement method\n\n"
                + "[§8](#8-cost-measurement-method) is not implemented in the benchmark tooling.\n",
                encoding="utf-8",
            )
            self.assertEqual(gate.check_repo(root), [])

    def test_rejects_stale_claim_phrasing_and_inflection_variants(self) -> None:
        banner = "# Doc\n\nRelease `v0.1.1` runs in the local test bench only; do not use real funds.\n"
        cases = (
            # Exact wording that the narrower patterns let through.
            (
                "docs/primitives.md",
                "ERC-6492 is designed to be compatible with ERC-6492 verifiers, with end-to-end testing pending.",
            ),
            ("docs/multichain.md", "GlauxChecks (refusing an SLH verifier address equal to it)."),
            (
                "docs/bundler-and-erc6492.md",
                "Accounts with post-quantum fingerprints remain outside ERC-6492 pre-creation sign-in "
                "until post-quantum account creation is qualified.",
            ),
            # Further inflections of the same three retired claims.
            ("docs/faq.md", "End-to-end ERC-6492 testing pending."),
            ("docs/concepts.md", "For ERC-6492 verifiers, end-to-end testing remains pending."),
            ("docs/overview.md", "`GlauxChecks` keeps rejecting an SLH verifier address equal to the fallback."),
            ("docs/threat-model.md", "The constructor Rejects an SLH verifier address equal to the fallback."),
            ("docs/post-quantum.md", "ERC-6492 stays closed until post-quantum creation is qualified."),
        )
        for rel, claim in cases:
            with self.subTest(rel=rel, claim=claim):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _write_clean_fixture(root)
                    page = root / rel
                    base = page.read_text(encoding="utf-8") if page.is_file() else banner
                    page.write_text(base, encoding="utf-8")
                    self.assertEqual(gate.check_repo(root), [])
                    page.write_text(base + "\n" + claim + "\n", encoding="utf-8")
                    self.assertEqual([(f.code, f.path) for f in gate.check_repo(root)], [("STALE_CLAIM", rel)])

    def test_stale_claim_exemptions_are_narrow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            additions = {
                # Historical release notes may keep the v0.3.0 initcode and the retired constructor wording.
                "CHANGELOG.md": (
                    "- `GlauxChecks` 18,121 B (initcode 18,403 B).\n"
                    "- `GlauxChecks` refuses an SLH verifier address equal to the software P-256 verifier address.\n"
                ),
                # The evidence page records the historical v0.3.0 -> v0.4.0 initcode delta.
                "docs/evidence.md": (
                    "## Release `v0.4.0` local measurements\n\n"
                    "### Historical v0.4.0 contract sizes\n\n"
                    "| `GlauxChecks` | `18,121 B` | `18,428 B` |\n"
                    "The prior `GlauxChecks` initcode was `18,403 B`.\n"
                ),
                # The older size may appear with explicit historical context.
                "docs/overview.md": "`GlauxChecks` initcode 20,685 B (initcode 18,428 B at the prior tag).\n",
                # Fenced code blocks are not prose.
                "docs/faq.md": "```text\nERC-6492 is not yet tested end to end; qualified account creation.\n```\n",
            }
            for rel, text in additions.items():
                page = root / rel
                page.write_text(page.read_text(encoding="utf-8") + "\n" + text, encoding="utf-8")
            self.assertEqual(gate.check_repo(root), [])

            # CHANGELOG.md is exempt from specific historical claims, with other stale-claim rules still active.
            changelog = root / "CHANGELOG.md"
            changelog.write_text(
                changelog.read_text(encoding="utf-8") + "\nERC-6492 is not yet tested end to end.\n", encoding="utf-8"
            )
            self.assertEqual([(f.code, f.path) for f in gate.check_repo(root)], [("STALE_CLAIM", "CHANGELOG.md")])

    def test_rejects_stale_initcode_in_current_evidence_sections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            page = root / "docs/evidence.md"
            base = page.read_text(encoding="utf-8")
            page.write_text(
                base
                + "\n## v0.5.0 pre-canonical candidate\n\n"
                + "| `GlauxChecks` | 20,378 B | 4,198 B | 18,428 B | 28,403 B |\n"
                + "\n## Release `v0.4.0` local measurements\n\n"
                + "### Historical v0.4.0 contract sizes\n\n"
                + "| `GlauxChecks` | `18,121 B` | `18,428 B` |\n"
                + "\n## Current CI scope and exclusions\n\n"
                + "`GlauxChecks` initcode is `18,428 B`.\n",
                encoding="utf-8",
            )
            self.assertEqual(
                [(f.code, f.path, f.line) for f in gate.check_repo(root)],
                [("STALE_CLAIM", "docs/evidence.md", base.count("\n") + 4),
                 ("STALE_CLAIM", "docs/evidence.md", base.count("\n") + 14)],
            )

    def test_rejects_stale_status_sections_but_allows_historical_lineage(self) -> None:
        stale_lines = (
            "- **What v0.3.0 contains:** the core contracts.",
            "- **What `v0.3.0` contains:** the core contracts.",
            "- **What is not in v0.3.0:** canonical deployments.",
            "- **What is not in `v0.3.0`:** canonical deployments.",
            "- **Status at `v0.3.0`.** Included since `v0.1.0`.",
            "Its status at tag `v0.3.0` is recorded below.",
            "The channel is inactive in `v0.3.0`.",
            "- **Limits.** Inactive in v0.3.0; future modules run via `DELEGATECALL`.",
            "Activation is off in `v0.3.0`.",
            "Activation is off through `v0.3.0`.",
            "The channel is not implemented in `v0.3.0` bytecode.",
            "The feature is not yet implemented in `v0.3.0`.",
            "The flag stays reserved-zero in `v0.3.0`.",
            "Current pre-release tag `v0.3.0` runs locally.",
            "Current pre-release tag `v0.1.1-rc.1` runs locally.",
            "The channel is absent from `v0.3.0`.",
            "Ships 10 compact selectors in `v0.3.0`.",
            "Includes 8 implemented ports in `v0.3.0`.",
            "- **What `v0.3.0` includes:** core contracts.",
        )
        for line in stale_lines:
            with self.subTest(line=line):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _write_clean_fixture(root)
                    page = root / "docs/whitepaper.md"
                    page.write_text(page.read_text(encoding="utf-8") + "\n" + line + "\n", encoding="utf-8")
                    findings = gate.check_repo(root)
                    self.assertEqual(
                        [(f.code, f.path) for f in findings], [("STATUS_VERSION_DRIFT", "docs/whitepaper.md")]
                    )
                    self.assertIn("v0.1.1-rc.1" if "-rc.1" in line else "v0.3.0", findings[0].message)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            page = root / "docs/whitepaper.md"
            page.write_text(
                page.read_text(encoding="utf-8")
                + "\n- **What `v0.1.1` contains:** the core contracts, included since v0.1.0.\n"
                + "- **What is not in `v0.1.1`:** canonical deployments.\n"
                + "- **Status at `v0.1.1`.** Included since `v0.1.0`; inactive in `v0.1.1`.\n"
                + "`GlauxAccount` is `+510 B` vs `v0.3.0`; this is not the `v0.3.0` tag build.\n"
                + "There is one trade-off in v0.3.0 documented in history.\n"
                + "```markdown\n## Status at v0.3.0\n```\n"
                + "The earlier DAG predates the v0.3.0 tag build and was off before `v0.1.0`.\n",
                encoding="utf-8",
            )
            self.assertEqual(gate.check_repo(root), [])

    def test_rejects_unreleased_latest_version_but_allows_unbroadcast_candidate(self) -> None:
        allowed = (
            "The `deploy/glaux-k1-testnet-candidate.json` candidate of `v0.1.1` is unbroadcast "
            "(`chains` empty until broadcast).\n"
            "Release `v0.1.1` holds an unbroadcast `canonical: false` candidate DAG.\n"
            "Unreleased changes since `v0.1.1` go to the changelog.\n"
            "Since `v0.1.1`, unreleased changes are tracked separately.\n"
            "`v0.1.1` is released, but the wallet is unreleased.\n"
            "The unreleased v0.1.1-rc.2 candidate has different pins.\n"
            "The unreleased `v0.1.2` line is not described here.\n"
            "```text\nunreleased v0.1.1 inside a code fence\n```\n"
        )
        rejected = (
            "On the current unreleased v0.1.1 tree, the pins bind a candidate.",
            "On the current unreleased `v0.1.1` tree, the pins bind a candidate.",
            "Unreleased, `v0.1.1` adds pins.",
            "| Unreleased `v0.1.1` candidate | none |",
            "`v0.1.1` (unreleased) candidate pins.",
            "`v0.1.1` is unreleased today.",
            "`v0.1.1` is an unreleased version.",
            "| `v0.1.1` | Unreleased |",
            "The **unreleased** release `v0.1.1` adds pins.",
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            page = root / "docs/evidence.md"
            clean = page.read_text(encoding="utf-8") + "\n" + allowed
            page.write_text(clean, encoding="utf-8")
            changelog = root / "CHANGELOG.md"
            changelog.write_text(
                changelog.read_text(encoding="utf-8") + "\nNotes for the unreleased `v0.1.1` tree.\n", encoding="utf-8"
            )
            self.assertEqual(gate.check_repo(root), [])
            for line in rejected:
                with self.subTest(line=line):
                    page.write_text(clean + "\n" + line + "\n", encoding="utf-8")
                    self.assertEqual(
                        [(f.code, f.path) for f in gate.check_repo(root)],
                        [("UNRELEASED_CURRENT_VERSION", "docs/evidence.md")],
                    )

    def test_rejects_client_kit_negations_only_when_sdk_package_exists(self) -> None:
        claims = (
            "No public client kit ships in `v0.1.1`.",
            "No client kit ships here.",
            "No public client SDK ships in `v0.1.1`.",
            "The TypeScript client SDK does not ship in this release.",
            "No public client kit shipped in `v0.1.1`.",
            "The release ships without a public client kit.",
            "Release `v0.1.1` excludes a public client kit.",
            "The public client kit is outside `v0.1.1`.",
            "The [public client kit](https://github.com/glaux-eth/glaux) is outside this release.",
            "The public client kit sits in the roadmap.",
            "The client kit sits in `docs/milestones.md`.",
            "The client kit remains open.",
            "Client kit on roadmap.",
        )
        for claim in claims:
            with self.subTest(claim=claim):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _write_clean_fixture(root)
                    page = root / "docs/milestones.md"
                    page.write_text(page.read_text(encoding="utf-8") + "\n" + claim + "\n", encoding="utf-8")
                    changelog = root / "CHANGELOG.md"
                    changelog.write_text(
                        changelog.read_text(encoding="utf-8") + "\n- " + claim + "\n", encoding="utf-8"
                    )
                    self.assertEqual(gate.check_repo(root), [])

                    (root / "sdk").mkdir()
                    (root / "sdk/package.json").write_text('{"name": "@glaux-eth/sdk"}\n', encoding="utf-8")
                    self.assertEqual(
                        [(f.code, f.path) for f in gate.check_repo(root)], [("STALE_CLAIM", "docs/milestones.md")]
                    )

    def test_rejects_compact_erc6492_pending_and_scans_sdk_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "docs/primitives.md").write_text(
                "# Primitives\n\n"
                "Release `v0.1.1` runs in the local test bench only; do not use real funds.\n\n"
                "| ERC-6492 designed, end-to-end test pending |\n",
                encoding="utf-8",
            )
            (root / "sdk").mkdir()
            (root / "sdk/package.json").write_text('{"name": "@glaux-eth/sdk"}\n', encoding="utf-8")
            (root / "sdk/README.md").write_text(
                "# SDK\n\nThe client kit sits in `sdk/`.\nNo public client SDK here.\n",
                encoding="utf-8",
            )
            findings = {(f.code, f.path) for f in gate.check_repo(root)}
            self.assertIn(("STALE_CLAIM", "docs/primitives.md"), findings)
            self.assertIn(("STALE_CLAIM", "sdk/README.md"), findings)
            (root / "sdk/README.md").write_text("# SDK\n\nThe client kit sits in `sdk/`.\n", encoding="utf-8")
            self.assertNotIn(("STALE_CLAIM", "sdk/README.md"), {(f.code, f.path) for f in gate.check_repo(root)})

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "sdk").mkdir()
            (root / "sdk/package.json").write_text('{"name": "@glaux-eth/sdk"}\n', encoding="utf-8")
            page = root / "docs/milestones.md"
            page.write_text(
                page.read_text(encoding="utf-8")
                + "\n`@glaux-eth/sdk` ships in `sdk/`; npm publication and a full end-user wallet remain open.\n"
                + "No public client SDK is published on npm yet.\n"
                + "No public client kit shipped in `v0.1.0`.\n"
                + "ERC-6492 passes locally; the hardware end-to-end test is pending.\n"
                + "ERC-6492 third-party end-to-end tests are pending.\n"
                + "```text\nno public client kit inside a code fence\n```\n",
                encoding="utf-8",
            )
            self.assertEqual(gate.check_repo(root), [])

    def test_sdk_readme_resolves_package_relative_code_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            sdk = root / "sdk"
            (sdk / "src").mkdir(parents=True)
            (sdk / "src/index.ts").touch()
            (sdk / "README.md").write_text("See `src/index.ts` and `src/missing.ts`.\n", encoding="utf-8")
            findings = gate.check_repo(root)
            self.assertEqual([(f.code, f.path) for f in findings], [("BROKEN_CODE_PATH", "sdk/README.md")])
            self.assertIn("src/missing.ts", findings[0].message)

    def test_rejects_stale_erc7579_negation_and_alpha_sdk_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            wp = root / "docs/whitepaper.md"
            wp.write_text(
                wp.read_text(encoding="utf-8") + "\nglaux does not implement EIP-7702 or ERC-7579.\n",
                encoding="utf-8",
            )
            sdk_doc = root / "docs/sdk.md"
            sdk_doc.write_text("# SDK\n\nVersion `0.1.0-alpha.0`.\n", encoding="utf-8")
            findings = {(f.code, f.path) for f in gate.check_repo(root)}
            self.assertIn(("STALE_CLAIM", "docs/whitepaper.md"), findings)
            self.assertIn(("STALE_CLAIM", "docs/sdk.md"), findings)

    def test_live_repository_passes_docs_consistency_gate(self) -> None:
        findings = gate.check_repo(REPO_ROOT)
        self.assertEqual(findings, [], "\n".join(f.format() for f in findings))


if __name__ == "__main__":
    unittest.main()
