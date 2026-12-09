"""Generated sequences must satisfy the strict reader's schema."""

import json

import pytest

from scripts.oracle import gen_machine
from scripts.oracle.glaux_oracle import vectors
from scripts.oracle.glaux_oracle.machine import Profile


@pytest.mark.parametrize("profile", list(Profile))
def test_generated_sequences_pass_strict_reader(profile: Profile) -> None:
    """Catch invalid world declarations in generated sequence documents, under each profile."""
    with gen_machine.generating(profile):
        runs = [run for builder in gen_machine.SEQUENCES for run in builder()]
    for run in runs:
        vectors.load_document(json.dumps(run.document()))


def test_publish_sequences_cover_both_birth_sizes_and_all_bundle_shapes() -> None:
    with gen_machine.generating(Profile.V04):
        names = {run.name for run in gen_machine.seq_publish()}
    assert names == {
        "s-29-history-n3",
        "s-29-history-n4",
        "s-29-spend",
        "s-29-spend-rollback",
        "s-29-bundle-replace",
        "s-29-bundle-replace-reserve",
        "s-29-bundle-reserve-reserve",
    }


def test_builders_refuse_to_run_without_a_bound_profile() -> None:
    """A builder outside `generating` has no profile to execute under: it stops instead of guessing one."""
    with pytest.raises(RuntimeError, match="no profile is bound"):
        gen_machine.seq_publish()
    with pytest.raises(RuntimeError, match="no profile is bound"):
        gen_machine.row_publish()


@pytest.mark.parametrize("value", ["spec", "v04"])
def test_command_line_profile_is_required_and_closed(value: str) -> None:
    assert gen_machine.parse_profile(["--profile", value]) is Profile(value)
    for argv in ([], ["--profile", "V04"], ["--profile", "v0.4.0"]):
        with pytest.raises(SystemExit):
            gen_machine.parse_profile(argv)


def test_generating_rejects_a_profile_name() -> None:
    with pytest.raises(TypeError):
        with gen_machine.generating("v04"):  # type: ignore[arg-type]
            pass
