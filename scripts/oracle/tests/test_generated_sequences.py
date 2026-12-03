"""Generated sequences must satisfy the strict reader's schema."""

import json

from scripts.oracle import gen_machine
from scripts.oracle.glaux_oracle import vectors


def test_generated_sequences_pass_strict_reader() -> None:
    """Catch invalid world declarations in generated sequence documents."""
    for builder in gen_machine.SEQUENCES:
        for run in builder():
            vectors.load_document(json.dumps(run.document()))


def test_publish_sequences_cover_both_birth_sizes_and_all_bundle_shapes() -> None:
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
