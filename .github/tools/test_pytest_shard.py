"""Unit tests for the deterministic pytest CI shard plugin."""

from types import SimpleNamespace

import pytest
import pytest_shard


def _config(shard_id: int, num_shards: int) -> SimpleNamespace:
    deselected: list[object] = []

    def getoption(name: str) -> int:
        if name == "--shard-id":
            return shard_id
        if name == "--num-shards":
            return num_shards
        raise KeyError(name)

    return SimpleNamespace(
        getoption=getoption,
        hook=SimpleNamespace(pytest_deselected=lambda items: deselected.extend(items)),
        deselected=deselected,
    )


def test_four_shards_partition_exact_items_without_overlap() -> None:
    original = [f"item-{i}" for i in range(13)]
    shards: list[list[str]] = []
    for shard_id in range(4):
        items = list(original)
        cfg = _config(shard_id, 4)
        pytest_shard.pytest_collection_modifyitems(cfg, items)
        assert len(items) + len(cfg.deselected) == len(original)
        shards.append(items)

    combined = [item for shard in shards for item in shard]
    assert len(combined) == len(original)
    assert set(combined) == set(original)


@pytest.mark.parametrize(("shard_id", "num_shards"), [(-1, 4), (4, 4), (0, 0)])
def test_invalid_shard_arguments_raise_usage_error(shard_id: int, num_shards: int) -> None:
    items = ["a", "b"]
    with pytest.raises(pytest.UsageError):
        pytest_shard.pytest_collection_modifyitems(_config(shard_id, num_shards), items)
