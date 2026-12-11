# SPDX-License-Identifier: MIT
"""Independent reader for the complete birth, reserve and certificate corpus payloads.

Wire grammar: spec lines 1242-1269, 1290-1301, 1381-1387.
Returned dictionaries include derived commitments (lines 1126-1131).
"""

from eth_utils import keccak

ZERO = bytes(32)
PQ_SIZE = 7889
INIT, CONFIG, UPDATE_SPEND, CERT = (
    keccak(text="glaux." + name)[:4] for name in ("initialize", "config", "updateAndSpend", "pqCert")
)


class Rejection(ValueError):
    """An exact account error name in args[0]."""


def require(valid, error="BadEncoding"):
    if not valid:
        raise Rejection(error)


class Reader:
    def __init__(self, wire):
        self.wire = wire
        self.pos = 0

    def take(self, size):
        end = self.pos + size
        require(end <= len(self.wire))
        value = self.wire[self.pos : end]
        self.pos = end
        return value

    def number(self, size=1):
        return int.from_bytes(self.take(size), "big")

    def ids(self):
        return tuple(self.take(32) for _ in range(4))

    def pq_opening(self):
        epoch = self.take(4)
        ids = self.ids()
        active = any(key != ZERO for key in ids)
        require(active == (epoch != bytes(4)))
        root = keccak(b"\x12" + epoch + b"".join(ids)) if active else ZERO
        return dict(pq_epoch=int.from_bytes(epoch, "big"), key_ids=ids, pq_root=root)

    def hash_opening(self):
        n = self.number()
        require(n in (3, 4))
        slots = tuple(self.take(32) for _ in range(n))
        pq = self.pq_opening()
        salt = self.take(32)
        x = keccak(b"\x11" + pq["pq_root"] + salt)
        return dict(**pq, n=n, slot_hashes=slots, salt=salt, x=x, c=commit(slots, x))

    def typed_key(self):
        kind = self.number()
        require(1 <= kind <= 4)
        key = self.take(64 if kind <= 2 else 20)
        return kind, key, keccak(bytes([kind]) + key)

    def sig(self, kind):
        ad = fields = b""
        if kind == 2:
            size = self.number()
            require(size >= 37)
            ad = self.take(size)
            size = self.number(2)
            require(size <= 1966)
            fields = self.take(size)
        return dict(
            kind=kind, authenticator_data=ad, client_data_fields=fields, word0=self.take(32), word1=self.take(32)
        )

    def curve_auth(self):
        hdr = self.number()
        n = 3 + ((hdr >> 4) & 1)
        a, b = hdr & 3, (hdr >> 2) & 3
        require(hdr < 32 and a < b < n)
        signers, slots = [], []
        for i in range(n):
            if i in (a, b):
                kind, key, slot = self.typed_key()
                signers.append((kind, key))
            else:
                slot = self.take(32)
            slots.append(slot)
        x = self.take(32)
        (k0, key0), (k1, key1) = signers
        opening = dict(
            n=n, i0=a, i1=b, kind0=k0, key0=key0, kind1=k1, key1=key1, slot_hashes=tuple(slots), x=x, c=commit(slots, x)
        )
        return dict(opening=opening, sig0=self.sig(k0), sig1=self.sig(k1))

    def proof(self):
        index = self.number()
        require(index < 4)
        return dict(index=index, pk=self.take(32), sig=self.take(7856))

    def proofs(self, positions):
        result = []
        for index in positions:
            proof = self.proof()
            require(proof["index"] == index)
            result.append(proof)
        return tuple(result)

    def birth(self):
        module, code_hash, policy = bytes(20), ZERO, ZERO
        if self.wire[self.pos:self.pos + 1] == b"\x00":
            self.take(1)
            pq = self.pq_opening()
            salt = self.take(32)
            x = keccak(b"\x11" + pq["pq_root"] + salt)
            module, code_hash, policy = self.take(20), self.take(32), self.take(32)
            c = keccak(b"\x10\x00" + module + code_hash + policy + x)
            opening = dict(**pq, salt=salt, x=x, c=c, n=0, slot_hashes=())
        else:
            opening = self.hash_opening()
        curves = []
        for _ in range(opening["n"]):
            kind, key, slot = self.typed_key()
            curves.append(dict(kind=kind, key=key, slot_hash=slot, sig=self.sig(kind)))
        positions = [i for i, key in enumerate(opening["key_ids"]) if key != ZERO]
        return dict(
            opening=opening, curve_proofs=tuple(curves), pq_mask=mask(positions), pq_proofs=self.proofs(positions),
            initial_module=module, initial_module_code_hash=code_hash, init_policy_hash=policy,
        )

    def certificate(self, mode_pq):
        opening = self.pq_opening() if mode_pq else self.hash_opening()
        ids = self.ids()
        a, b = self.proof(), self.proof()
        positions = [i for i, key in enumerate(ids) if key != ZERO and key not in opening["key_ids"]]
        return dict(
            opening=opening,
            new_key_ids=ids,
            pair=dict(a=a, b=b),
            new_mask=mask(positions),
            proofs=self.proofs(positions),
        )

    def update(self, *, bundled=False):
        auth = self.curve_auth()
        op, index = self.number(), self.number()
        # D interface v1.8 lines 158-163: n-dependent checks belong to applyUpdate.
        require(op in ((1, 2, 3, 4) if bundled else (1, 2, 3, 4, 5)) and (op < 4 or index == 0))
        root, old_salt, new_salt = self.take(32), self.take(32), self.take(32)
        ids = proofs = ()
        old = possession = None
        kind, key = 0, b""
        module, code_hash, policy = bytes(20), ZERO, ZERO
        if op == 5:
            module, code_hash, policy = self.take(20), self.take(32), self.take(32)
        elif op == 4:
            old = self.pq_opening()
            ids = self.ids()
            proofs = self.proofs(i for i in range(4) if old["key_ids"][i] == ZERO and ids[i] != ZERO)
        elif op in (1, 2):
            kind, key, _ = self.typed_key()
            possession = self.sig(kind)
        return dict(
            **auth,
            op=op,
            index=index,
            pq_root=root,
            old_salt=old_salt,
            new_salt=new_salt,
            new_kind=kind,
            new_key=key,
            possession_sig=possession,
            old_pq_opening=old,
            new_key_ids=ids,
            reserve_proofs=proofs,
            module=module, module_code_hash=code_hash, init_policy_hash=policy,
        )

    def spend(self):
        until = self.number(5)
        # D interface v1.8 lines 141-143: expiry is checked by the spending machine.
        auth = self.curve_auth()
        calls = []
        for _ in range(self.number()):
            to, size = self.take(20), self.number()
            require(size <= 32)
            value = self.take(size)
            require(not value or value[0] != 0)
            budget = self.number(4)
            require(budget > 0)
            data = self.take(self.number(3))
            calls.append(dict(to=to, value=int.from_bytes(value, "big"), min_call_gas=budget, data=data))
        return dict(**auth, valid_until=until, calls=dict(calls=tuple(calls)))


def commit(slots, x):
    return keccak(bytes([0x10, len(slots)]) + b"".join(slots) + x)


def mask(positions):
    return sum(1 << i for i in positions)


def decode(wire, *, mode_pq=False):
    r = Reader(wire)
    selector = r.take(4)
    if selector == INIT:
        result = dict(segment=r.birth())
    elif selector == CONFIG:
        result = dict(block=r.update())
    elif selector == UPDATE_SPEND:
        count = r.number()
        require(count > 0)
        result = dict(blocks=tuple(r.update(bundled=True) for _ in range(count)), spend=r.spend())
    elif selector == CERT:
        count = r.number()
        require(1 <= count <= 4)
        result = dict(certificates=tuple(r.certificate(mode_pq) for _ in range(count)))
    else:
        raise ValueError("selector outside the possession corpus")
    require(r.pos == len(wire))
    return result


def entry(wire):
    r = Reader(wire)
    c, size = r.take(32), r.number(2)
    bounded = Reader(r.take(size))
    birth = bounded.birth() if size else None
    require(bounded.pos == size)
    return dict(c=c, birth_len=size, birth=birth, account_data_offset=r.pos)
