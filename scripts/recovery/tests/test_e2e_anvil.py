"""Live two-chain Anvil end-to-end tests proving E2, E3, and E4 with the independent CLI."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path

import eth_abi
import pytest
from eth_utils import keccak, to_checksum_address
from web3 import Web3
from web3.exceptions import Web3Exception

from scripts.recovery import chain, cli, codec, crypto, descriptor, signers

REPO_ROOT = Path(__file__).resolve().parents[3]

# Deterministic NICK CREATE2 component addresses bound by COLD_HASH and CHECKS_HASH
# (testnet candidate, canonical: false).
P256_SOFT_ADDR = bytes.fromhex("a8aa7d6525ab427d1a4a51ce2a4b2ad7d97d6ef3")
SLH_VERIFIER_ADDR = bytes.fromhex("8e54ce06a80620061bf0c54251f5f888b800caf9")
CHECKS_ADDR = bytes.fromhex("7eeb55a568a267465a1744b24c2b7c78c388be7c")
COLD_ADDR = bytes.fromhex("f787c1aa21a75352b7f72dba97bdbd3811db4a80")

# Nick's deterministic deployment proxy runtime bytecode (test/base/ChainCode.sol).
NICK_RUNTIME = bytes.fromhex(
    "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3"
)

# Minimal runtime contract that logs TOPIC_CONFIGURED with calldata as log data on any call:
#   36 6000 6000 37   (calldatacopy(0, 0, calldatasize()))
#   7f <TOPIC_CONFIGURED>
#   36 6000 a1        (log1(0, calldatasize(), topic0))
#   00                (stop)
SPOOFER_RUNTIME = bytes.fromhex("3660006000377f") + crypto.TOPIC_CONFIGURED + bytes.fromhex("366000a100")

# Minimal runtime contract that emits Discover(slotHash) with the first calldata word as slotHash on any call:
#   6000 35           (calldataload(0), the forged topic1)
#   7f <TOPIC_DISCOVER>
#   6000 6000 a2      (log2(0, 0, topic0, topic1))
#   00                (stop)
DISCOVER_SPOOFER_RUNTIME = bytes.fromhex("6000357f") + crypto.TOPIC_DISCOVER + bytes.fromhex("60006000a200")

P256_SK_A = int.from_bytes(bytes.fromhex("11" * 32), "big")
P256_SK_B = int.from_bytes(bytes.fromhex("22" * 32), "big")
SECP_SK_C = bytes.fromhex("33" * 32)
SECP_SK_D = bytes.fromhex("44" * 32)
SECP_SK_E = bytes.fromhex("55" * 32)
P256_SK_F = int.from_bytes(bytes.fromhex("66" * 32), "big")

SALT_1 = bytes.fromhex("a1" * 32)
SALT_2 = bytes.fromhex("b2" * 32)

# Custom error selectors from src/lib/GlauxConstants.sol.
ERR_BAD_CONFIG = keccak(text="BadConfig()")[:4]
ERR_BAD_AUTH = keccak(text="BadAuth()")[:4]

REQUIRED_ARTIFACTS = (
    ("GlauxSlhVerifier.sol", "GlauxSlhVerifier.json"),
    ("P256Verifier.sol", "P256Verifier.json"),
    ("GlauxChecks.sol", "GlauxChecks.json"),
    ("GlauxCold.sol", "GlauxCold.json"),
    ("GlauxAccount.sol", "GlauxAccount.json"),
    ("GlauxEntry.sol", "GlauxEntry.json"),
)


@dataclass(frozen=True, slots=True)
class LiveAnvilChain:
    """Running Anvil instance with deployed v0.1.1 glaux contracts."""

    rpc_url: str
    chain_id: int
    web3: Web3
    funder: str
    deployment: descriptor.DeploymentRef


def _missing_artifacts(root: Path) -> list[str]:
    return [
        f"{subdir}/{filename}" for subdir, filename in REQUIRED_ARTIFACTS if not (root / subdir / filename).is_file()
    ]


def _locate_out_dir() -> Path | None:
    """Return the artifact root; an explicit but incomplete `GLAUX_OUT_DIR` fails instead of skipping."""
    env_dir = os.environ.get("GLAUX_OUT_DIR")
    if env_dir:
        missing = _missing_artifacts(Path(env_dir))
        if missing:
            pytest.fail(f"GLAUX_OUT_DIR={env_dir} lacks compiled artifacts: {missing}")
        return Path(env_dir)
    for root in (REPO_ROOT / "out", REPO_ROOT / "out-osaka"):
        if not _missing_artifacts(root):
            return root
    return None


def _load_artifact_hex(out_dir: Path, subdir: str, filename: str, field: str) -> bytes:
    payload = json.loads((out_dir / subdir / filename).read_text(encoding="utf-8"))
    raw = payload[field]["object"]
    text = raw[2:] if raw.startswith("0x") else raw
    return bytes.fromhex(text)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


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


def _send_tx(
    w3: Web3,
    funder: str,
    *,
    to: bytes | None,
    data: bytes,
    value: int = 0,
    gas: int = 12_000_000,
) -> dict[str, object]:
    tx: dict[str, object] = {
        "from": funder,
        "data": "0x" + data.hex(),
        "value": value,
        "gas": gas,
    }
    if to is not None:
        tx["to"] = to_checksum_address(to)
    tx_hash = w3.eth.send_transaction(tx)  # type: ignore[arg-type]
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    return dict(receipt)


def _eth_call_revert_data(w3: Web3, to: bytes, data: bytes) -> bytes | None:
    """Return the revert data of an `eth_call` at the latest block, or `None` when the call succeeds."""
    response = w3.provider.make_request(
        "eth_call", [{"to": to_checksum_address(to), "data": "0x" + data.hex()}, "latest"]
    )
    error = response.get("error")
    if error is None:
        return None
    raw = error.get("data") if isinstance(error, dict) else None
    assert isinstance(raw, str) and raw.startswith("0x"), f"eth_call reverted without hex revert data: {error!r}"
    return bytes.fromhex(raw[2:])


def _etch_constructed_at(w3: Web3, target: bytes, initcode: bytes) -> None:
    """Run initcode at target address so address(this)-bound immutables match test-world hashes."""
    checksum = to_checksum_address(target)
    w3.provider.make_request("anvil_setCode", [checksum, "0x" + initcode.hex()])
    runtime = bytes(w3.eth.call({"to": checksum}))
    assert runtime, f"constructor at {checksum} returned empty runtime"
    w3.provider.make_request("anvil_setCode", [checksum, "0x" + runtime.hex()])


def _deploy_world(w3: Web3, funder: str, out_dir: Path) -> descriptor.DeploymentRef:
    w3.provider.make_request("anvil_setCode", [to_checksum_address(crypto.NICK), "0x" + NICK_RUNTIME.hex()])

    slh_runtime = _load_artifact_hex(out_dir, "GlauxSlhVerifier.sol", "GlauxSlhVerifier.json", "deployedBytecode")
    p256_runtime = _load_artifact_hex(out_dir, "P256Verifier.sol", "P256Verifier.json", "deployedBytecode")
    w3.provider.make_request("anvil_setCode", [to_checksum_address(SLH_VERIFIER_ADDR), "0x" + slh_runtime.hex()])
    w3.provider.make_request("anvil_setCode", [to_checksum_address(P256_SOFT_ADDR), "0x" + p256_runtime.hex()])

    # Construct GlauxChecks(P256_SOFT, SLH_VERIFIER) at CHECKS_ADDR and GlauxCold(P256_SOFT, CHECKS_ADDR) at
    # COLD_ADDR so SELF = address(this) matches COLD_HASH and checks.codehash matches CHECKS_HASH live.
    checks_init = _load_artifact_hex(out_dir, "GlauxChecks.sol", "GlauxChecks.json", "bytecode") + eth_abi.encode(
        ["address", "address"],
        [to_checksum_address(P256_SOFT_ADDR), to_checksum_address(SLH_VERIFIER_ADDR)],
    )
    _etch_constructed_at(w3, CHECKS_ADDR, checks_init)

    cold_init = _load_artifact_hex(out_dir, "GlauxCold.sol", "GlauxCold.json", "bytecode") + eth_abi.encode(
        ["address", "address"],
        [to_checksum_address(P256_SOFT_ADDR), to_checksum_address(CHECKS_ADDR)],
    )
    _etch_constructed_at(w3, COLD_ADDR, cold_init)

    # Deploy GlauxAccount(P256_SOFT, COLD_ADDR, CHECKS_ADDR): constructor enforces COLD_HASH & CHECKS_HASH live!
    acct_init = _load_artifact_hex(out_dir, "GlauxAccount.sol", "GlauxAccount.json", "bytecode") + eth_abi.encode(
        ["address", "address", "address"],
        [to_checksum_address(P256_SOFT_ADDR), to_checksum_address(COLD_ADDR), to_checksum_address(CHECKS_ADDR)],
    )
    rc_impl = _send_tx(w3, funder, to=None, data=acct_init)
    assert rc_impl["status"] == 1
    impl_addr = bytes.fromhex(str(rc_impl["contractAddress"])[2:])

    # Deploy GlauxEntry(impl_addr).
    entry_init = _load_artifact_hex(out_dir, "GlauxEntry.sol", "GlauxEntry.json", "bytecode") + eth_abi.encode(
        ["address"],
        [to_checksum_address(impl_addr)],
    )
    rc_entry = _send_tx(w3, funder, to=None, data=entry_init)
    assert rc_entry["status"] == 1
    entry_addr = bytes.fromhex(str(rc_entry["contractAddress"])[2:])

    init_h = crypto.init_hash(impl_addr)
    live_init_h = bytes(w3.eth.call({"to": to_checksum_address(impl_addr), "data": "0x" + crypto.ABI_INIT_HASH.hex()}))
    assert live_init_h == init_h

    dep = descriptor.DeploymentRef(
        deployer=crypto.NICK,
        implementation=impl_addr,
        entry=entry_addr,
        p256_soft=P256_SOFT_ADDR,
        slh_verifier=SLH_VERIFIER_ADDR,
        checks=CHECKS_ADDR,
        cold=COLD_ADDR,
        init_hash=init_h,
    )
    descriptor.validate_deployment(dep)
    return dep


@contextmanager
def _anvil_world(anvil_bin: str, out_dir: Path, *, chain_id: int) -> Iterator[LiveAnvilChain]:
    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [
            anvil_bin,
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--chain-id",
            str(chain_id),
            "--silent",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        w3 = _wait_for_rpc(url, proc)
    except RuntimeError as exc:
        diagnostics = _stop_anvil(proc)
        raise RuntimeError(f"{exc}; anvil stderr: {diagnostics or '<empty>'}") from exc
    except BaseException:
        _stop_anvil(proc)
        raise
    try:
        funder = w3.eth.accounts[0]
        dep = _deploy_world(w3, funder, out_dir)
        yield LiveAnvilChain(rpc_url=url, chain_id=chain_id, web3=w3, funder=funder, deployment=dep)
    finally:
        _stop_anvil(proc)


def _stop_anvil(proc: subprocess.Popen[bytes]) -> str:
    """Stop anvil, close its pipes, and return captured stderr for diagnostics."""
    if proc.poll() is None:
        proc.terminate()
    try:
        _, err = proc.communicate(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        _, err = proc.communicate(timeout=5.0)
    return (err or b"").decode("utf-8", errors="replace").strip()


class _PrunedLogsRpcProxy:
    """Wraps a real `Web3RpcClient` while simulating a pruned RPC that refuses `get_logs`."""

    def __init__(self, inner: chain.Web3RpcClient) -> None:
        self._inner = inner

    def chain_id(self) -> int:
        return self._inner.chain_id()

    def latest_block(self) -> tuple[int, bytes]:
        return self._inner.latest_block()

    def get_block(self, block_number: int) -> tuple[int, bytes]:
        return self._inner.get_block(block_number)

    def get_code(self, address: bytes, *, block_number: int | None = None) -> bytes:
        return self._inner.get_code(address, block_number=block_number)

    def storage_word(self, address: bytes, slot: int, block_number: int) -> bytes:
        return self._inner.storage_word(address, slot, block_number)

    def eth_call(self, to: bytes, data: bytes, *, block_number: int | None = None) -> bytes:
        return self._inner.eth_call(to, data, block_number=block_number)

    def get_logs(
        self,
        *,
        address: bytes | None,
        topics: Sequence[bytes | None],
        from_block: int,
        to_block: int,
    ) -> list[chain.RpcLog]:
        raise chain.PrunedHistoryError("simulated pruned RPC node")

    def get_tx(self, tx_hash: bytes) -> chain.RpcTx | None:
        return self._inner.get_tx(tx_hash)


def _write_deployment_json(path: Path, dep: descriptor.DeploymentRef) -> None:
    path.write_text(
        json.dumps(
            {
                "deployer": "0x" + dep.deployer.hex(),
                "implementation": "0x" + dep.implementation.hex(),
                "entry": "0x" + dep.entry.hex(),
                "p256_soft": "0x" + dep.p256_soft.hex(),
                "slh_verifier": "0x" + dep.slh_verifier.hex(),
                "checks": "0x" + dep.checks.hex(),
                "cold": "0x" + dep.cold.hex(),
                "init_hash": "0x" + dep.init_hash.hex(),
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def test_e2e_two_chain_anvil_e2_exit_e3_untouched_receive_only_and_e4_discovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Prove E2 (A+B loss -> C+D exit), E3 (untouched receive-only), and E4 (topic0 + pruned RPC) live."""
    anvil_bin = shutil.which("anvil")
    out_dir = _locate_out_dir()
    if anvil_bin is None and os.environ.get("GLAUX_OUT_DIR"):
        pytest.fail("GLAUX_OUT_DIR requests the live Anvil E2E run, but no anvil binary is on PATH")
    if anvil_bin is None or out_dir is None:
        pytest.skip("live Anvil E2E requires anvil binary and compiled Foundry artifacts (out/ or GLAUX_OUT_DIR)")

    with (
        _anvil_world(anvil_bin, out_dir, chain_id=31337) as chain_a,
        _anvil_world(anvil_bin, out_dir, chain_id=31338) as chain_b,
    ):
        assert chain_a.deployment == chain_b.deployment
        dep = chain_a.deployment
        dep_path = tmp_path / "deployment.json"
        _write_deployment_json(dep_path, dep)

        # Create 4-key personal setup: A (P256 raw), B (WebAuthn P256), C (secp256k1 raw), D (secp256k1 EIP-712).
        s_a = signers.LocalP256Signer(P256_SK_A)
        s_b = signers.LocalWebAuthnP256Signer(P256_SK_B, rp_id="glaux.example")
        s_c = signers.LocalSecp256k1Signer(SECP_SK_C, kind=crypto.KIND_SECP256K1_RAW)
        s_d = signers.LocalSecp256k1Signer(SECP_SK_D, kind=crypto.KIND_SECP256K1_EIP712)
        s_e = signers.LocalSecp256k1Signer(SECP_SK_E, kind=crypto.KIND_SECP256K1_RAW)
        s_f = signers.LocalP256Signer(P256_SK_F)

        account, c0, birth_seg = signers.build_birth_segment((s_a, s_b, s_c, s_d), deployment=dep)
        birth_bytes = codec.encode_birth_segment(birth_seg)

        # Fund account on Chain A (1 ETH) and untouched receive-only deposit on Chain B (2 ETH, zero code!).
        bob = bytes.fromhex("b0" * 20)
        carol = bytes.fromhex("c0" * 20)
        assert _send_tx(chain_a.web3, chain_a.funder, to=account, data=b"", value=10**18)["status"] == 1
        assert _send_tx(chain_b.web3, chain_b.funder, to=account, data=b"", value=2 * 10**18)["status"] == 1
        assert bytes(chain_b.web3.eth.get_code(to_checksum_address(account))) == b""
        assert chain_b.web3.eth.get_balance(to_checksum_address(account)) == 2 * 10**18

        # Step 1 (Everyday A+B on Chain A): atomic creation + spend 0.1 ETH to Bob through GlauxEntry.
        state0 = descriptor.DerivedAccountState(
            account=account,
            n=4,
            slot_hashes=birth_seg.opening.slot_hashes,
            pq_epoch=0,
            key_ids=birth_seg.opening.key_ids,
            pq_root=crypto.ZERO_WORD,
            salt=crypto.ZERO_WORD,
            commitment=c0,
            update_nonce=0,
        )
        valid_until = int(chain_a.web3.eth.get_block("latest")["timestamp"]) + 3600
        spend_ab = signers.build_spend_payload(
            state0,
            chain_id=chain_a.chain_id,
            spend_nonce=0,
            valid_until=valid_until,
            voter0=(0, s_a),
            voter1=(1, s_b),
            calls=(crypto.CallSpec(to=bob, value=10**17, min_call_gas=30_000, data=b""),),
        )
        entry_birth_spend = codec.encode_entry_payload(
            codec.EntryPayload(c=c0, birth=birth_seg, account_calldata=codec.encode_spend_calldata(spend_ab))
        )
        rc_birth = _send_tx(chain_a.web3, chain_a.funder, to=dep.entry, data=entry_birth_spend)
        assert rc_birth["status"] == 1
        assert chain_a.web3.eth.get_balance(to_checksum_address(bob)) == 10**17

        # Plant a spoofed non-clone contract on Chain A emitting identical TOPIC_CONFIGURED with the same slot hashes.
        spoofer_addr = bytes.fromhex("0000000000000000000000000000000000009999")
        chain_a.web3.provider.make_request(
            "anvil_setCode", [to_checksum_address(spoofer_addr), "0x" + SPOOFER_RUNTIME.hex()]
        )
        spoof_data = eth_abi.encode(
            ["uint8", "bytes32[4]", "uint32", "bytes32[4]", "bytes32"],
            [4, list(birth_seg.opening.slot_hashes), 0, [crypto.ZERO_WORD] * 4, crypto.ZERO_WORD],
        )
        assert _send_tx(chain_a.web3, chain_a.funder, to=spoofer_addr, data=spoof_data)["status"] == 1

        # Plant a second non-clone contract on Chain A that emits Discover(slotHash) for the C and D slot hashes.
        discover_spoofer_addr = bytes.fromhex("0000000000000000000000000000000000009998")
        chain_a.web3.provider.make_request(
            "anvil_setCode", [to_checksum_address(discover_spoofer_addr), "0x" + DISCOVER_SPOOFER_RUNTIME.hex()]
        )
        for forged in (s_c.slot_hash, s_d.slot_hash):
            assert _send_tx(chain_a.web3, chain_a.funder, to=discover_spoofer_addr, data=forged)["status"] == 1

        # Step 2a (E4 topic0 scan via CLI on live Chain A): the Configured spoofer is rejected as a non-clone, and
        # the account is authenticated at one fixed block before its Configured log is reported.
        rc_scan = cli.main(["discover", "--rpc", chain_a.rpc_url, "--deployment", str(dep_path), "--from-block", "0"])
        assert rc_scan == 0
        scan_out = json.loads(capsys.readouterr().out)
        assert scan_out["metrics"]["total_configured_logs"] == 2
        assert scan_out["metrics"]["valid_clones"] == 1
        assert scan_out["metrics"]["rejected_non_clones"] == 1
        assert scan_out["metrics"]["rejected_unverified_clones"] == 0
        assert [cand["account"] for cand in scan_out["candidates"]] == ["0x" + account.hex()]
        assert scan_out["candidates"][0]["matching_slot_indices"] == [0, 1, 2, 3]

        # Step 2b (E4 discovery by curve key via CLI): locate the account by C+D through authenticated Discover
        # logs at one fixed block, and reject the Discover spoofer.
        rc_disc = cli.main(
            [
                "discover",
                "--rpc",
                chain_a.rpc_url,
                "--deployment",
                str(dep_path),
                "--from-block",
                "0",
                "--slot-hash",
                "0x" + s_c.slot_hash.hex(),
                "--slot-hash",
                "0x" + s_d.slot_hash.hex(),
                "--min-matching-keys",
                "2",
            ]
        )
        assert rc_disc == 0
        disc_out = json.loads(capsys.readouterr().out)
        assert disc_out["metrics"]["total_discover_logs"] == 4
        assert disc_out["metrics"]["matched_accounts"] == 1
        assert len(disc_out["queries"]) == 2
        for query in disc_out["queries"]:
            # Each slot hash has two emitters: the account at birth and the spoofer.
            assert query["metrics"]["total_discover_logs"] == 2
            assert query["metrics"]["valid_clones"] == 1
            assert query["metrics"]["rejected_non_clones"] == 1
            assert query["metrics"]["rejected_unverified_clones"] == 0
            assert query["metrics"]["matched_accounts"] == 1
        assert len(disc_out["candidates"]) == 1
        discovered_account = disc_out["candidates"][0]["account"]
        assert discovered_account == "0x" + account.hex()

        # Step 3 (E2 recovery via CLI): export descriptor from Chain A, then sign A->E and B->F with C+D.
        desc0_path = tmp_path / "desc0.json"
        rc_exp = cli.main(
            [
                "export-descriptor",
                "--rpc",
                chain_a.rpc_url,
                "--account",
                discovered_account,
                "--deployment",
                str(dep_path),
                "--out",
                str(desc0_path),
            ]
        )
        assert rc_exp == 0
        capsys.readouterr()

        monkeypatch.setenv("E2E_KEY_C", SECP_SK_C.hex())
        monkeypatch.setenv("E2E_KEY_D", SECP_SK_D.hex())
        monkeypatch.setenv("E2E_KEY_E", SECP_SK_E.hex())
        monkeypatch.setenv("E2E_KEY_F", P256_SK_F.to_bytes(32, "big").hex())

        desc1_path = tmp_path / "desc1.json"
        assert (
            cli.main(
                [
                    "sign-update",
                    "--descriptor",
                    str(desc0_path),
                    "--out",
                    str(desc1_path),
                    "--op",
                    "REPLACE",
                    "--index",
                    "0",
                    "--new-salt",
                    "0x" + SALT_1.hex(),
                    "--voter0-index",
                    "2",
                    "--voter0-kind",
                    "3",
                    "--voter0-env",
                    "E2E_KEY_C",
                    "--voter1-index",
                    "3",
                    "--voter1-kind",
                    "4",
                    "--voter1-env",
                    "E2E_KEY_D",
                    "--new-kind",
                    "3",
                    "--new-key-env",
                    "E2E_KEY_E",
                ]
            )
            == 0
        )
        capsys.readouterr()

        desc2_path = tmp_path / "desc2.json"
        assert (
            cli.main(
                [
                    "sign-update",
                    "--descriptor",
                    str(desc1_path),
                    "--out",
                    str(desc2_path),
                    "--op",
                    "REPLACE",
                    "--index",
                    "1",
                    "--new-salt",
                    "0x" + SALT_2.hex(),
                    "--voter0-index",
                    "2",
                    "--voter0-kind",
                    "3",
                    "--voter0-env",
                    "E2E_KEY_C",
                    "--voter1-index",
                    "3",
                    "--voter1-kind",
                    "4",
                    "--voter1-env",
                    "E2E_KEY_D",
                    "--new-kind",
                    "1",
                    "--new-key-env",
                    "E2E_KEY_F",
                ]
            )
            == 0
        )
        capsys.readouterr()

        desc2 = descriptor.load_descriptor_json(desc2_path.read_text(encoding="utf-8"))
        state2 = descriptor.validate_descriptor(desc2)
        assert state2.update_nonce == 2
        b1 = codec.parse_update_block(desc2.updates[0].block_bytes, 0)[0]
        b2 = codec.parse_update_block(desc2.updates[1].block_bytes, 0)[0]

        # Deliver both replacements + spend 0.2 ETH with new pair E+F on Chain A!
        rpc_a = chain.Web3RpcClient(chain_a.web3)
        view_a = chain.reconstruct_with_descriptor(rpc_a, desc2)
        assert view_a.needs_birth is False
        assert [u.update_nonce for u in view_a.pending_updates] == [1, 2]

        spend_ef_a = signers.build_spend_payload(
            state2,
            chain_id=chain_a.chain_id,
            spend_nonce=1,
            valid_until=valid_until,
            voter0=(0, s_e),
            voter1=(1, s_f),
            calls=(crypto.CallSpec(to=bob, value=2 * 10**17, min_call_gas=30_000, data=b""),),
        )
        txs_a = signers.build_catchup_transactions(view_a, deployment=dep, updates=(b1, b2), spend=spend_ef_a)
        assert len(txs_a) == 1
        assert _send_tx(chain_a.web3, chain_a.funder, to=txs_a[0].to, data=txs_a[0].calldata)["status"] == 1
        assert chain_a.web3.eth.get_balance(to_checksum_address(bob)) == 3 * 10**17
        assert chain_a.web3.eth.get_balance(to_checksum_address(account)) == 7 * 10**17

        # The topic0 scan matches current seats only: the retired keys A and B, still named by the birth
        # Configured log, find nothing; their replacements E and F find the account.
        retired_scan = chain.discover_accounts_by_topic0(
            rpc_a, dep, candidate_slot_hashes=[s_a.slot_hash, s_b.slot_hash]
        )
        assert retired_scan.candidates == ()
        assert retired_scan.metrics.rejected_unverified_clones == 0
        current_scan = chain.discover_accounts_by_topic0(
            rpc_a, dep, candidate_slot_hashes=[s_e.slot_hash, s_f.slot_hash], min_matching_keys=2
        )
        assert [(cand.account, cand.matching_slot_indices) for cand in current_scan.candidates] == [(account, (0, 1))]

        # A view pinned below the head carries the number and the hash of that block, and the state read there.
        birth_block = int(str(rc_birth["blockNumber"]))
        assert birth_block < rpc_a.latest_block()[0]
        view_at_birth = chain.reconstruct_chain_state(rpc_a, account, dep, to_block=birth_block)
        assert view_at_birth.block_number == birth_block
        assert view_at_birth.block_hash == bytes(chain_a.web3.eth.get_block(birth_block)["hash"])
        assert view_at_birth.state is not None
        assert (view_at_birth.state.nonce, view_at_birth.state.update_nonce) == (1, 0)
        assert view_at_birth.updates == ()

        # Verify retired pair A+B is now rejected on Chain A. Every attempt uses the live spend nonce and an unexpired
        # validUntil, and a positive control with the same fields succeeds, so the only failure cause is authority.
        _, live_a = chain.read_live_state(rpc_a, account, dep)
        assert live_a is not None
        assert (live_a.nonce, live_a.update_nonce) == (2, 2)
        probe_calls = (crypto.CallSpec(to=bob, value=1, min_call_gas=30_000, data=b""),)
        control_ef = signers.build_spend_payload(
            state2,
            chain_id=chain_a.chain_id,
            spend_nonce=2,
            valid_until=valid_until,
            voter0=(0, s_e),
            voter1=(1, s_f),
            calls=probe_calls,
        )
        assert _eth_call_revert_data(chain_a.web3, account, codec.encode_spend_calldata(control_ef)) is None

        # (a) A+B open the retired configuration, which no longer opens the live commitment: BadConfig().
        stale_spend_ab = signers.build_spend_payload(
            state0,
            chain_id=chain_a.chain_id,
            spend_nonce=2,
            valid_until=valid_until,
            voter0=(0, s_a),
            voter1=(1, s_b),
            calls=probe_calls,
        )
        stale_calldata = codec.encode_spend_calldata(stale_spend_ab)
        assert _eth_call_revert_data(chain_a.web3, account, stale_calldata) == ERR_BAD_CONFIG
        assert _send_tx(chain_a.web3, chain_a.funder, to=account, data=stale_calldata)["status"] == 0

        # (b) Retired key A signing slot 1 (now F, same P-256 kind) under the live opening: BadAuth().
        probe_digest = crypto.spend_digest(account, chain_a.chain_id, 2, valid_until, crypto.calls_hash(probe_calls))
        forged_sig1 = s_a.sign_digest(account, crypto.vote_digest(account, probe_digest, 1, s_f.slot_hash))
        forged_calldata = codec.encode_spend_calldata(replace(control_ef, sig1=forged_sig1))
        assert _eth_call_revert_data(chain_a.web3, account, forged_calldata) == ERR_BAD_AUTH
        assert _send_tx(chain_a.web3, chain_a.funder, to=account, data=forged_calldata)["status"] == 0

        assert chain_a.web3.eth.get_balance(to_checksum_address(bob)) == 3 * 10**17
        _, live_a_after = chain.read_live_state(rpc_a, account, dep)
        assert live_a_after is not None
        assert live_a_after.raw_word == live_a.raw_word

        # Step 4 (E3 untouched network receive-only recovery on Chain B WITHOUT keys A or B!):
        rpc_b = chain.Web3RpcClient(chain_b.web3)
        rc_plan_b = cli.main(["plan-exit", "--rpc", chain_b.rpc_url, "--descriptor", str(desc2_path)])
        assert rc_plan_b == 0
        plan_b = json.loads(capsys.readouterr().out)
        assert plan_b["deployed"] is False
        assert plan_b["needs_birth"] is True
        assert plan_b["pending_update_nonces"] == [1, 2]

        view_b = chain.reconstruct_with_descriptor(rpc_b, desc2)
        valid_until_b = int(chain_b.web3.eth.get_block("latest")["timestamp"]) + 3600
        spend_ef_b = signers.build_spend_payload(
            state2,
            chain_id=chain_b.chain_id,
            spend_nonce=0,
            valid_until=valid_until_b,
            voter0=(0, s_e),
            voter1=(1, s_f),
            calls=(crypto.CallSpec(to=carol, value=5 * 10**17, min_call_gas=30_000, data=b""),),
        )
        txs_b = signers.build_catchup_transactions(view_b, deployment=dep, updates=(b1, b2), spend=spend_ef_b)
        assert len(txs_b) == 1
        assert txs_b[0].to == dep.entry
        assert _send_tx(chain_b.web3, chain_b.funder, to=txs_b[0].to, data=txs_b[0].calldata)["status"] == 1

        # Verify identical CREATE2 address on Chain B, Carol received 0.5 ETH, and full RPC reconstruction matches.
        assert chain_b.web3.eth.get_balance(to_checksum_address(carol)) == 5 * 10**17
        assert chain_b.web3.eth.get_balance(to_checksum_address(account)) == 15 * 10**17
        assert bytes(chain_b.web3.eth.get_code(to_checksum_address(account))) == crypto.clone_runtime(
            dep.implementation
        )
        reconstructed_b = chain.reconstruct_chain_state(rpc_b, account, dep)
        assert reconstructed_b.state is not None
        assert reconstructed_b.state.update_nonce == 2
        assert reconstructed_b.state.nonce == 1
        assert reconstructed_b.birth is not None
        assert reconstructed_b.birth.segment_bytes == birth_bytes
        assert [u.block_bytes for u in reconstructed_b.updates] == [u.block_bytes for u in desc2.updates]

        # Step 5 (E4 pruned-RPC resilience): descriptor reconciles live Chain B even when eth_getLogs is pruned!
        pruned_rpc_b = _PrunedLogsRpcProxy(rpc_b)
        view_pruned = chain.reconstruct_with_descriptor(pruned_rpc_b, desc2)
        assert view_pruned.deployed is True
        assert view_pruned.needs_birth is False
        assert view_pruned.pending_updates == ()
        assert view_pruned.state is not None
        assert view_pruned.state.update_nonce == 2
        # The proxy genuinely refuses history: log-based reconstruction fails where the descriptor path succeeds.
        with pytest.raises(chain.PrunedHistoryError):
            chain.reconstruct_chain_state(pruned_rpc_b, account, dep)
