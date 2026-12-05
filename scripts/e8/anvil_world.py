"""Two-chain live Anvil harness, deterministic key fixtures, and result models for E8."""

from __future__ import annotations

import shutil
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from typing import Any

import eth_abi
from eth_abi.exceptions import DecodingError
from eth_account import Account
from eth_utils import to_checksum_address
from web3 import Web3
from web3.exceptions import Web3Exception

CHAIN_A_ID = 31337
CHAIN_B_ID = 31338

FUND_CHAIN_A_WEI = 10**18  # 1.0 ETH
SPEND_CHAIN_A_WEI = 25 * 10**16  # 0.25 ETH
PREFUND_CHAIN_B_WEI = 2 * 10**18  # 2.0 ETH
SPEND_CHAIN_B_WEI = 5 * 10**17  # 0.5 ETH

# Deterministic secp256k1 private keys shared identically across all 4 stacks.
KEY_BYTES: dict[str, bytes] = {
    "A": bytes.fromhex("11" * 32),
    "B": bytes.fromhex("22" * 32),
    "C": bytes.fromhex("33" * 32),
    "D": bytes.fromhex("44" * 32),
    "E": bytes.fromhex("55" * 32),
    "F": bytes.fromhex("66" * 32),
}

KEY_ADDRESSES: dict[str, str] = {
    label: to_checksum_address(Account.from_key(sk).address) for label, sk in KEY_BYTES.items()
}

RECIPIENT_A = to_checksum_address(bytes.fromhex("a0" * 20))
RECIPIENT_B = to_checksum_address(bytes.fromhex("b0" * 20))

# Standard Error(string) selector = keccak256("Error(string)")[:4]
_ERROR_STRING_SELECTOR = bytes.fromhex("08c379a0")


@dataclass(frozen=True, slots=True)
class AnvilChain:
    """Running Anvil instance for one isolated network."""

    name: str
    rpc_url: str
    chain_id: int
    web3: Web3
    funder: str
    deployer: str


@dataclass(frozen=True, slots=True)
class TxResult:
    """Result of a single live transaction on Anvil."""

    status: int
    gas_used: int
    calldata_bytes: int
    tx_hash: str
    contract_address: str | None
    receipt: dict[str, Any]


@dataclass(frozen=True)
class StepMeasurement:
    """Recorded metrics for one protocol step."""

    label: str
    chain: str
    tx_count: int
    gas_used: int
    calldata_bytes: int
    succeeded: bool
    detail: str = ""


@dataclass(frozen=True)
class StackScenarioResult:
    """Structured outcome for one wallet stack in one E8 scenario."""

    stack: str
    stack_name: str
    scenario: str
    authority_model: str
    counterfactual_address: str
    same_address_both_chains: bool
    chain_a_spend_ok: bool
    chain_b_recovered: bool
    chain_b_recovery_mode: str
    chain_b_recipient_balance_wei: int
    retired_keys_rejected_on_b: bool | None
    chain_a_replay_revert_reason: str | None
    chain_a_log_reconstructible: bool
    mandatory_offchain_archive_bytes: int
    portable_artifact_bytes: int
    offchain_artifact_note: str
    chain_b_deploy_and_recovery_txs: int
    chain_b_deploy_and_recovery_gas: int
    chain_b_deploy_and_recovery_calldata_bytes: int
    steps: list[StepMeasurement] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def decode_revert_reason(revert_data: bytes | None) -> str | None:
    """Decode ABI ``Error(string)`` revert data or return hex selector."""
    if revert_data is None:
        return None
    if len(revert_data) == 0:
        return "empty revert"
    if len(revert_data) >= 4 and revert_data[:4] == _ERROR_STRING_SELECTOR:
        try:
            (message,) = eth_abi.decode(["string"], revert_data[4:])
            return str(message)
        except (DecodingError, ValueError, OverflowError):
            # eth_abi.DecodingError (e.g. InsufficientDataBytes) is NOT a ValueError subclass.
            return "0x" + revert_data.hex()
    return "0x" + revert_data[:4].hex()


def require_assertions_enabled() -> None:
    """Refuse to run live fixtures when ``assert`` statements are stripped (``python -O``).

    The adapters back every reported boolean (for example ``retired_keys_rejected_on_b``)
    with ``assert`` checks; under ``-O`` those checks vanish and the hard-coded result
    fields would be emitted without any live evidence.
    """
    if sys.flags.optimize:
        raise RuntimeError("E8 live fixtures rely on assert-based checks; refusing to run under python -O")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _stop_anvil(proc: subprocess.Popen[bytes]) -> str:
    if proc.poll() is None:
        proc.terminate()
    try:
        _, err = proc.communicate(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        _, err = proc.communicate(timeout=5.0)
    return (err or b"").decode("utf-8", errors="replace").strip()


def _wait_for_rpc(url: str, proc: subprocess.Popen[bytes], *, timeout_sec: float = 10.0) -> Web3:
    w3 = Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": 5.0}))
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"anvil exited with code {proc.returncode} before {url} became ready")
        try:
            if w3.is_connected():
                _ = w3.eth.chain_id
                return w3
        except (Web3Exception, OSError):
            pass
        time.sleep(0.05)
    raise RuntimeError(f"anvil at {url} did not become ready within {timeout_sec}s")


@contextmanager
def launch_anvil(*, name: str, chain_id: int, anvil_bin: str | None = None) -> Iterator[AnvilChain]:
    """Start a clean local Anvil chain and terminate it deterministically on exit."""
    resolved_bin = anvil_bin or shutil.which("anvil")
    if not resolved_bin:
        raise RuntimeError("anvil binary not found on PATH")
    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [
            resolved_bin,
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--chain-id",
            str(chain_id),
            "--timestamp",
            "1700000000",
            "--silent",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        w3 = _wait_for_rpc(url, proc)
    except RuntimeError as exc:
        diag = _stop_anvil(proc)
        raise RuntimeError(f"{exc}; anvil stderr: {diag or '<empty>'}") from exc
    except BaseException:
        _stop_anvil(proc)
        raise
    try:
        accounts = w3.eth.accounts
        yield AnvilChain(
            name=name,
            rpc_url=url,
            chain_id=chain_id,
            web3=w3,
            funder=accounts[0],
            deployer=accounts[1],
        )
    finally:
        _stop_anvil(proc)


@contextmanager
def two_chain_world(anvil_bin: str | None = None) -> Iterator[tuple[AnvilChain, AnvilChain]]:
    """Launch two isolated Anvil chains: Chain A (31337) and Chain B (31338)."""
    require_assertions_enabled()
    with (
        launch_anvil(name="chain_a", chain_id=CHAIN_A_ID, anvil_bin=anvil_bin) as chain_a,
        launch_anvil(name="chain_b", chain_id=CHAIN_B_ID, anvil_bin=anvil_bin) as chain_b,
    ):
        yield chain_a, chain_b


def send_tx(
    chain: AnvilChain,
    *,
    to: str | bytes | None,
    data: bytes,
    value: int = 0,
    gas: int = 15_000_000,
    sender: str | None = None,
) -> TxResult:
    """Send a transaction on ``chain`` and return its receipt metrics."""
    tx: dict[str, Any] = {
        "from": sender or chain.funder,
        "data": "0x" + data.hex(),
        "value": value,
        "gas": gas,
    }
    if to is not None:
        tx["to"] = to_checksum_address(to)
    tx_hash = chain.web3.eth.send_transaction(tx)  # type: ignore[arg-type]
    receipt = dict(chain.web3.eth.wait_for_transaction_receipt(tx_hash))
    contract_addr = receipt.get("contractAddress")
    return TxResult(
        status=int(receipt["status"]),
        gas_used=int(receipt["gasUsed"]),
        calldata_bytes=len(data),
        tx_hash=tx_hash.hex() if hasattr(tx_hash, "hex") else str(tx_hash),
        contract_address=to_checksum_address(contract_addr) if contract_addr else None,
        receipt=receipt,
    )


def eth_call_revert_data(
    chain: AnvilChain,
    *,
    to: str | bytes,
    data: bytes,
    sender: str | None = None,
    value: int = 0,
) -> bytes | None:
    """Execute ``eth_call`` and return raw revert bytes (or ``None`` if it succeeds)."""
    call_obj: dict[str, Any] = {
        "to": to_checksum_address(to),
        "data": "0x" + data.hex(),
    }
    if sender is not None:
        call_obj["from"] = to_checksum_address(sender)
    if value:
        call_obj["value"] = hex(value)
    response = chain.web3.provider.make_request("eth_call", [call_obj, "latest"])
    error = response.get("error")
    if error is None:
        return None
    raw = error.get("data") if isinstance(error, dict) else None
    if isinstance(raw, str) and raw.startswith("0x"):
        return bytes.fromhex(raw[2:])
    return b""


def etch_code(chain: AnvilChain, target: str | bytes, runtime_bytes: bytes) -> None:
    """Set runtime bytecode at ``target`` via ``anvil_setCode``."""
    resp = chain.web3.provider.make_request("anvil_setCode", [to_checksum_address(target), "0x" + runtime_bytes.hex()])
    if "error" in resp:
        raise RuntimeError(f"anvil_setCode failed at {target!r}: {resp['error']}")


def etch_constructed_at(chain: AnvilChain, target: str | bytes, initcode: bytes) -> None:
    """Execute ``initcode`` at ``target`` so ``address(this)`` immutables bind to ``target``."""
    checksum = to_checksum_address(target)
    etch_code(chain, checksum, initcode)
    runtime = bytes(chain.web3.eth.call({"to": checksum}))
    if not runtime:
        raise RuntimeError(f"Constructor at {checksum} returned empty runtime bytecode")
    etch_code(chain, checksum, runtime)
