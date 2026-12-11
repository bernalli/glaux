"""Recovery of PQ-native accounts and module transitions."""

from dataclasses import replace

import eth_abi
import pytest

from scripts.oracle.glaux_oracle import slh
from scripts.recovery import chain, codec, crypto, descriptor, signers
from scripts.recovery.tests.test_chain import (
    SIGNER_A,
    SIGNER_C,
    SIGNER_D,
    FakeRpcClient,
    _configured_log_data,
    _deployment,
)
from scripts.recovery.tests.test_descriptor import _slh_keypairs

MODULE = b"1" * 20
CODE = b"2" * 32
POLICY = b"3" * 32


def test_native_birth_descriptor_commits_module_triple():
    pairs = _slh_keypairs()
    keys = [pk for _, pk in pairs]
    ids = (crypto.key_id(keys[0]), bytes(32), crypto.key_id(keys[1]), bytes(32))
    vector = (1).to_bytes(4, "big") + b"".join(ids)
    root = crypto.keccak(b"\x12" + vector)
    x = crypto.keccak(b"\x11" + root + bytes(32))
    c = crypto.keccak(b"\x10\x00" + MODULE + CODE + POLICY + x)
    dep = _deployment()
    account = crypto.create2_address(c, dep.init_hash)
    proofs = b"".join(
        bytes([i]) + pk + slh.sign(sk, crypto.birth_pq_digest(account, c, i, ids[i]))
        for i, (sk, pk) in zip((0, 2), pairs, strict=True)
    )
    wire = b"\0" + vector + bytes(32) + MODULE + CODE + POLICY + proofs
    desc = descriptor.RecoveryDescriptor(
        descriptor.DESCRIPTOR_SCHEMA,
        "0.6.0",
        account,
        dep,
        descriptor.BirthRecord(c, wire),
        (),
        (),
    )
    recovered = descriptor.validate_descriptor(descriptor.load_descriptor_json(descriptor.dump_descriptor_json(desc)))
    assert recovered.n == 0 and recovered.pq_root == root
    assert recovered.module_epoch == 1
    assert recovered.module_config.packed == MODULE + CODE + POLICY
    segment, end = codec.parse_birth_segment(wire)
    assert codec.encode_birth_segment(segment) == wire and end == 16027
    with pytest.raises(descriptor.DescriptorError, match="signature"):
        corrupt = wire[:-1] + bytes([wire[-1] ^ 1])
        descriptor.validate_descriptor(replace(desc, birth=descriptor.BirthRecord(c, corrupt)))
    for offset in (4, 133, 217, 249):
        bad = bytearray(wire)
        bad[offset] ^= 1
        with pytest.raises(descriptor.DescriptorError):
            descriptor.validate_descriptor(
                replace(desc, birth=descriptor.BirthRecord(c, bytes(bad))), verify_signatures=False
            )

    # A PQ-native birth announces the module with Migrated. A later pqSetModule revokes it at epoch two.
    rpc = FakeRpcClient(head_block=20)
    rpc.codes[account] = crypto.clone_runtime(dep.implementation)
    rpc.calls[account, crypto.ABI_STATE] = (crypto.ANCHORED | crypto.MODE_PQ).to_bytes(32, "big")
    rpc.calls[account, crypto.ABI_PQ_ROOT] = root
    tx = b"T" * 32
    rpc.txs[tx] = chain.RpcTx(tx, dep.entry, c + len(wire).to_bytes(2, "big") + wire, 10)
    rpc.logs = [
        chain.RpcLog(account, (crypto.TOPIC_CONFIGURED,), _configured_log_data(0, (), 1, ids, bytes(32)), 10, tx, 3),
        chain.RpcLog(
            account,
            (crypto.TOPIC_MIGRATED,),
            eth_abi.encode(["address", "bytes32", "bytes32"], [MODULE, CODE, POLICY]),
            10,
            tx,
            4,
        ),
        chain.RpcLog(account, (crypto.TOPIC_MODULE_CHANGED,), (2).to_bytes(32, "big") + bytes(96), 15, b"U" * 32, 1),
    ]
    module_slot = int.from_bytes(crypto.keccak(text="glaux.account.module"), "big") - 1
    rpc.storage[account, module_slot, 20] = (2 << 160).to_bytes(32, "big")
    view = chain.reconstruct_chain_state(rpc, account, dep)
    assert (view.module_epoch, view.module_config) == (2, crypto.ModuleConfig())
    view = chain.reconstruct_with_descriptor(rpc, desc)
    assert (view.module_epoch, view.module_config) == (2, crypto.ModuleConfig())
    rpc.storage.clear()
    with pytest.raises(chain.StateMismatchError, match="pinned storage"):
        chain.reconstruct_chain_state(rpc, account, dep)
    with pytest.raises(chain.StateMismatchError, match="PQ-only birth"):
        chain.reconstruct_with_descriptor(rpc, desc)
    rpc.storage[account, module_slot, 20] = ((1 << 160) | int.from_bytes(MODULE, "big")).to_bytes(32, "big")
    hash_slot = int.from_bytes(crypto.keccak(text="glaux.account.moduleHash"), "big") - 1
    rpc.storage[account, hash_slot, 20] = CODE
    with pytest.raises(chain.StateMismatchError, match="PQ-only birth"):
        chain.reconstruct_with_descriptor(rpc, desc)


def test_config_module_replay_and_revocation():
    dep = _deployment()
    account, c, segment = signers.build_birth_segment((SIGNER_A, SIGNER_C, SIGNER_D), deployment=dep)
    desc = descriptor.RecoveryDescriptor(
        descriptor.DESCRIPTOR_SCHEMA,
        "0.6.0",
        account,
        dep,
        descriptor.BirthRecord(c, codec.encode_birth_segment(segment)),
        (),
        (),
    )
    state = descriptor.birth_state(desc)
    for epoch, config in enumerate((crypto.ModuleConfig(MODULE, CODE, POLICY), crypto.ModuleConfig()), 1):
        block, signed_state = signers.build_update_block(
            state,
            op=5,
            index=0,
            new_salt=bytes([epoch]) * 32,
            voter0=(0, SIGNER_A),
            voter1=(2, SIGNER_D),
            module_config=config,
        )
        wire = codec.encode_update_block(block)
        assert wire.endswith(config.packed)
        assert codec.parse_config_calldata(crypto.SEL_CONFIG + wire) == block
        assert descriptor.update_identity(wire)[2] == crypto.keccak(config.packed)
        record = descriptor.UpdateRecord(epoch, "SET_MODULE", wire)
        desc = replace(desc, updates=desc.updates + (record,))
        state = descriptor.validate_descriptor(desc)
        assert signed_state == state
        assert state.slot_hashes == segment.opening.slot_hashes
        assert (state.module_epoch, state.module_config) == (epoch, config)
        with pytest.raises(codec.CodecError, match="SET_MODULE"):
            codec.parse_update_and_spend_calldata(crypto.SEL_UPDATE_SPEND + b"\x01" + wire)


def test_migration_binds_policy_to_wire_and_signed_digest():
    account = b"A" * 20
    keys = [b"a" * 32, b"b" * 32]
    ids = tuple(crypto.key_id(pk) for pk in keys) + (bytes(32), bytes(32))
    opening = codec.PqOpening(1, ids, crypto.pq_root(1, ids))
    pair = codec.PqPair(*(codec.PqSig(i, pk, bytes(7856)) for i, pk in enumerate(keys)))
    payload = codec.MigraPayload((), opening, MODULE, CODE, pair, POLICY)
    wire = codec.encode_migra_calldata(payload)
    assert wire[137:221] == MODULE + CODE + POLICY
    assert codec.parse_migra_calldata(wire) == payload
    with pytest.raises(codec.CodecError):
        codec.parse_migra_calldata(wire[:189] + wire[221:])
    with pytest.raises(codec.CodecError):
        codec.parse_migra_calldata(wire[:137] + bytes(52) + wire[189:])
    typehash = crypto.keccak(
        text="GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"
    )
    fields = eth_abi.encode(
        ["bytes32", "bytes32", "address", "bytes32", "bytes32"], [typehash, opening.pq_root, MODULE, CODE, POLICY]
    )
    expected = crypto.keccak(b"\x19\x00" + account + crypto.keccak(fields))
    assert crypto.migra_digest(account, opening.pq_root, MODULE, CODE, POLICY) == expected
    assert crypto.migra_digest(account, opening.pq_root, MODULE, CODE) != expected


def test_module_event_epoch_reconstruction():
    def event(topic, fields, values, pos):
        return chain.RpcLog(bytes(20), (topic,), eth_abi.encode(fields, values), 10, bytes(32), pos)

    triple = ["address", "bytes32", "bytes32"]
    migration = event(crypto.TOPIC_MIGRATED, triple, [MODULE, CODE, POLICY], 0)
    revocation = event(crypto.TOPIC_MODULE_CHANGED, ["uint32", *triple], [2, bytes(20), bytes(32), bytes(32)], 1)
    assert chain.replay_module_logs([migration]) == (1, crypto.ModuleConfig(MODULE, CODE, POLICY))
    assert chain.replay_module_logs([migration, revocation]) == (2, crypto.ModuleConfig())
    with pytest.raises(chain.StateMismatchError):
        chain.replay_module_logs([revocation])
    with pytest.raises(chain.MalformedLogError):
        chain.replay_module_logs([replace(migration, data=migration.data[:-32])])
