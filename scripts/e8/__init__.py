"""E8 honest comparative untouched-network recovery fixtures.

This package compares four pinned smart-account stacks live on two isolated
local Anvil chains (Chain A active, Chain B untouched receive-only):

- Glaux (local repository build)
- Sequence v3 (0xsequence/wallet-contracts-v3)
- Safe Smart Account v1.5.0 (safe-global/safe-smart-account)
- Coinbase Smart Wallet v1.1.0 (coinbase/smart-wallet)

All third-party upstream repositories are cloned and compiled strictly
out-of-tree via ``scripts.e8.fetch_and_build`` and are never vendored into the
Glaux repository tree.
"""
