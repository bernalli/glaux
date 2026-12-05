"""Wallet stack adapters for E8 live two-chain untouched-network comparative fixtures."""

from scripts.e8.adapters.coinbase import run_coinbase_scenario
from scripts.e8.adapters.glaux import run_glaux_scenario
from scripts.e8.adapters.safe import run_safe_scenario
from scripts.e8.adapters.sequence import run_sequence_scenario

SCENARIO_THREE_KEY = "three_key_sequential_retirement"
SCENARIO_FOUR_KEY = "four_key_simultaneous_ab_loss"

__all__ = [
    "SCENARIO_FOUR_KEY",
    "SCENARIO_THREE_KEY",
    "run_coinbase_scenario",
    "run_glaux_scenario",
    "run_safe_scenario",
    "run_sequence_scenario",
]
