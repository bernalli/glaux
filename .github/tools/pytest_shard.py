"""Deterministic item-level sharding plugin for parallel CI runs."""

import pytest


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register shard selection flags."""
    parser.addoption("--shard-id", type=int, default=0, help="Zero-based shard index.")
    parser.addoption("--num-shards", type=int, default=1, help="Total number of shards.")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Keep only items assigned to the active shard."""
    num_shards = config.getoption("--num-shards")
    shard_id = config.getoption("--shard-id")
    if num_shards < 1 or not (0 <= shard_id < num_shards):
        raise pytest.UsageError(f"invalid shard {shard_id}/{num_shards}")
    if num_shards == 1:
        return
    selected = [item for idx, item in enumerate(items) if idx % num_shards == shard_id]
    deselected = [item for idx, item in enumerate(items) if idx % num_shards != shard_id]
    if deselected:
        config.hook.pytest_deselected(items=deselected)
    items[:] = selected
