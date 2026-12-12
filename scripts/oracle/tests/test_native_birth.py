"""Native birth wire, initialization and module policy authorization."""

import pytest
from eth_abi import encode
from eth_utils import keccak

from scripts.oracle.glaux_oracle import consts, encoding
from scripts.oracle.tests import world_support as w


@pytest.mark.parametrize("count", (2, 3, 4))
def test_native_birth_layout(count):
    pks = [w.word(i + 1) for i in range(count)]
    ids = b"".join(map(keccak, pks)) + bytes((4 - count) * 32)
    raw = b"\0" + (1).to_bytes(4, "big") + ids + bytes(32 + 84)
    raw += b"".join(bytes([i]) + pk + bytes(7856) for i, pk in enumerate(pks))
    segment, end = encoding.parse_birth_segment(raw, 0)
    root = keccak(b"\x12" + raw[1:133])
    x = keccak(b"\x11" + root + bytes(32))
    assert segment.opening.c == keccak(b"\x10\0" + bytes(84) + x)
    assert end == (16027, 23916, 31805)[count - 2]
    assert encoding.encode_operation(encoding.Initialize(segment)) == consts.SEL_INIT + raw


@pytest.fixture(scope="module", params=[False, True])
def native_birth(request):
    signer = w.PqSigner()
    occupied = (1, 3)
    ids = tuple(keccak(signer.public(i)) if i in occupied else w.ZERO for i in range(4))
    reserve = (1).to_bytes(4, "big") + b"".join(ids)
    root = keccak(b"\x12" + reserve)
    triple = (w.MODULE, keccak(b"module"), w.word(77)) if request.param else (w.ZERO_ADDRESS, w.ZERO, w.ZERO)
    c = keccak(b"\x10\0" + b"".join(triple) + keccak(b"\x11" + root + w.ZERO))
    account = w.create_address(c)
    raw = b"\0" + reserve + w.ZERO + b"".join(triple)
    for i in occupied:
        d = w.digest(
            "GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)",
            account,
            ["bytes32", "uint8", "bytes32"],
            [c, i, ids[i]],
        )
        raw += bytes([i]) + signer.public(i) + signer.sign(i, d)
    return raw, account, root, triple


def test_native_birth_state_and_events(native_birth):
    raw, account, root, (module, code_hash, policy) = native_birth
    pre = w.make_world(account=account, anchored=False)
    result = w.run(pre, consts.SEL_INIT + raw, to=account)
    assert result.status == "success"
    slots = result.world.accounts[account].storage
    assert slots[consts.STATE_SLOT] == consts.ANCHORED | consts.MODE_PQ
    assert slots[consts.PQ_ROOT_SLOT] == int.from_bytes(root)
    assert slots[consts.MODULE_SLOT] == int.from_bytes(module) | (int(module != bytes(20)) << 160)
    assert slots[consts.MODULE_HASH_SLOT] == int.from_bytes(code_hash)
    assert slots[consts.INIT_POLICY_SLOT] == int.from_bytes(policy)
    assert [event.topics for event in result.events] == [(consts.TOPIC_CONFIGURED,), (consts.TOPIC_MIGRATED,)]
    assert result.events[1].data == encode(["address", "bytes32", "bytes32"], [module, code_hash, policy])


@pytest.mark.parametrize(
    "defect,error",
    [
        ("salt", "BadConfig"),
        ("epoch", "BadConfig"),
        ("single", "BadConfig"),
        ("duplicate", "BadConfig"),
        ("order", "BadEncoding"),
        ("proof", "BadAuth"),
        ("module", "BadConfig"),
        ("trailing", "BadEncoding"),
    ],
)
def test_native_birth_rejects_malformed_and_unauthorized_requests(native_birth, defect, error):
    raw, account, _, _ = native_birth
    mutated = bytearray(raw)
    if defect == "salt":
        mutated[133] = 1
    elif defect == "epoch":
        mutated[4] = 2
    elif defect == "single":
        mutated[101:133] = w.ZERO
        del mutated[-7889:]
    elif defect == "duplicate":
        mutated[101:133] = mutated[37:69]
    elif defect == "order":
        mutated[249:] = raw[-7889:] + raw[249:-7889]
    elif defect == "proof":
        mutated[-1] ^= 1
    elif defect == "module":
        mutated[165:217] = bytes(52)
        mutated[217] = 1
    else:
        mutated.append(0)
    pre = w.make_world(account=account, anchored=False)
    w.assert_revert(w.run(pre, consts.SEL_INIT + mutated, to=account), pre, error)


MODULE_VOTE = (
    "GlauxModuleConfigVote(uint16 updateNonce,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash,"
    "bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
)


def module_block(cfg, account, record, nonce=1, salt=w.word(55), generic_vote=False):
    subject = keccak(b"".join(record))
    d = w.digest(
        w.CONFIG_TYPE, account, ["uint16", "uint8", "uint8", "bytes32", "bytes32"], [nonce, 5, 0, subject, salt]
    )
    signatures = b""
    for i, key in enumerate(cfg.keys[:2]):
        vote = w.vote_digest(account, d, i, key.slot_hash)
        if key.kind == 4 and not generic_vote:
            typed = w.typed_digest(
                account,
                MODULE_VOTE,
                ["uint16", "address", "bytes32", "bytes32", "bytes32", "uint8", "bytes32"],
                [nonce, *record, salt, i, key.slot_hash],
            )
            signatures += w.Key(3, key.secret).sign(typed, account)
        else:
            signatures += key.sign(vote, account)
    return cfg.curve_opening() + signatures + b"\x05\0" + cfg.pq_root + cfg.salt + salt + b"".join(record)


def test_module_config_kind4_vote_and_revoke():
    from dataclasses import replace

    cfg = w.Config(keys=(w.Key(4, 1), w.Key(3, 2), w.Key(3, 3)))
    account, pre = cfg.address, w.make_world(cfg)
    record = (w.MODULE, pre.accounts[w.MODULE].code_hash, w.word(321))
    call = consts.SEL_CONFIG + module_block(cfg, account, record)
    op = encoding.parse_operation(call)
    assert op.block.init_policy_hash == record[2]
    assert encoding.encode_operation(op) == call
    wrong_vote = module_block(cfg, account, record, generic_vote=True)
    w.assert_revert(w.run(pre, consts.SEL_CONFIG + wrong_vote), pre, "BadAuth")
    bad_record = (w.ZERO_ADDRESS, w.ZERO, w.word(321))
    w.assert_revert(w.run(pre, consts.SEL_CONFIG + module_block(cfg, account, bad_record)), pre, "BadConfig")
    installed = w.run(pre, call)
    assert installed.status == "success"
    assert installed.world.accounts[account].storage[consts.INIT_POLICY_SLOT] == 321
    assert [e.topics for e in installed.events] == [(consts.TOPIC_MODULE_CHANGED,), (consts.TOPIC_KEY_CHANGED,)]
    assert installed.events[0].data == encode(["uint32", "address", "bytes32", "bytes32"], [1, *record])
    assert installed.events[1].data == encode(
        ["uint16", "uint8", "uint8", "bytes32", "bytes32"], [1, 5, 0, keccak(b"".join(record)), w.word(55)]
    )
    after = replace(cfg, salt=w.word(55))
    revoked = w.run(
        installed.world,
        consts.SEL_CONFIG + module_block(after, account, (w.ZERO_ADDRESS, w.ZERO, w.ZERO), 2, w.word(56)),
    )
    assert revoked.status == "success"
    slots = revoked.world.accounts[account].storage
    assert (slots[consts.MODULE_SLOT], slots[consts.MODULE_HASH_SLOT], slots[consts.INIT_POLICY_SLOT]) == (
        2 << 160,
        0,
        0,
    )


@pytest.mark.parametrize("second", [False, True])
def test_update_spend_refuses_module_in_each_position(second):
    from scripts.oracle.glaux_oracle.errors import GlauxError

    cfg = w.Config()
    first, following = w.update(cfg)
    block = module_block(
        following if second else cfg, cfg.address, (w.ZERO_ADDRESS, w.ZERO, w.ZERO), 2 if second else 1
    )
    data = w.update_spend([first, block] if second else [block, first], w.spend(cfg))
    pre = w.make_world(cfg)
    w.assert_revert(w.run(pre, data), pre, "BadEncoding")
    with pytest.raises(GlauxError, match="BadEncoding"):
        encoding.parse_operation(data)


def test_migration_bumps_existing_epoch_and_policy_binds_pq_module():
    signer = w.PqSigner()
    cfg = w.pq_config(signer)
    pre = w.make_world(cfg)
    slots = pre.accounts[cfg.address].storage
    slots[w.MODULE_SLOT] = (5 << 160) | int.from_bytes(w.MODULE)
    slots[w.INIT_POLICY_SLOT] = 123
    install = w.pq_migra(cfg, signer, module=w.MODULE, module_hash=keccak(b"module"), init_policy_hash=w.word(234))
    migrated = w.run(pre, install)
    assert migrated.status == "success"
    slots = migrated.world.accounts[cfg.address].storage
    assert slots[w.MODULE_SLOT] >> 160 == 6
    assert slots[w.INIT_POLICY_SLOT] == 234
    tampered = bytearray(install)
    tampered[189] ^= 1
    w.assert_revert(w.run(pre, bytes(tampered)), pre, "BadAuth")
    revoke = w.pq_module(cfg, signer, module=w.ZERO_ADDRESS, module_hash=w.ZERO, module_epoch=7)
    bad = bytearray(revoke)
    bad[188] = 1
    w.assert_revert(w.run(migrated.world, bytes(bad)), migrated.world, "BadConfig")
    revoked = w.run(migrated.world, revoke)
    assert revoked.status == "success"
    slots = revoked.world.accounts[cfg.address].storage
    assert (slots[w.MODULE_SLOT], slots[w.INIT_POLICY_SLOT]) == (7 << 160, 0)
