"""Wallet stack adapters for E8 live two-chain untouched-network comparative fixtures."""

from scripts.e8.adapters.coinbase import run_coinbase_scenario, run_coinbase_webauthn
from scripts.e8.adapters.glaux import (
    GlauxDagPlan,
    plan_glaux_dag,
    run_glaux_erc4337_empty_recipient,
    run_glaux_scenario,
    run_glaux_webauthn,
)
from scripts.e8.adapters.safe import run_safe_scenario
from scripts.e8.adapters.sequence import run_sequence_scenario

SCENARIO_THREE_KEY = "three_key_sequential_retirement"
SCENARIO_FOUR_KEY = "four_key_simultaneous_ab_loss"

__all__ = [
    "SCENARIO_FOUR_KEY",
    "SCENARIO_THREE_KEY",
    "GlauxDagPlan",
    "plan_glaux_dag",
    "run_coinbase_scenario",
    "run_coinbase_webauthn",
    "run_glaux_erc4337_empty_recipient",
    "run_glaux_scenario",
    "run_glaux_webauthn",
    "run_safe_scenario",
    "run_sequence_scenario",
]
