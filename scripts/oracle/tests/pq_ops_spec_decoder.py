# SPDX-License-Identifier: MIT
"""Decode the wire fields of the four post-quantum operations (spec §5.6)."""

from eth_utils import keccak

CERT, MIGRA, SPEND, MODULE = (
    keccak(text="glaux." + name)[:4] for name in ("pqCert", "migra", "pqSpend", "pqSetModule")
)
ZERO_ID = bytes(32)


class BadEncoding(ValueError):
    """The input does not satisfy the wire grammar."""


class Reader:
    def __init__(self, data: bytes, offset: int = 0):
        if not 0 <= offset <= len(data):
            raise BadEncoding("offset")
        self.data = data
        self.offset = offset

    def take(self, size):
        end = self.offset + size
        if end > len(self.data):
            raise BadEncoding("truncated field")
        value = self.data[self.offset : end]
        self.offset = end
        return value

    def uint(self, size):
        return int.from_bytes(self.take(size), "big")

    def count(self, minimum):
        k = self.uint(1)
        if not minimum <= k <= 4:
            raise BadEncoding("certificate count")
        return k

    def ids(self):
        return tuple(self.take(32) for _ in range(4))

    def pq_opening(self):
        epoch = self.uint(4)
        ids = self.ids()
        if bool(epoch) != any(key != ZERO_ID for key in ids):
            raise BadEncoding("epoch and key identifiers disagree")
        return dict(pq_epoch=epoch, key_ids=ids)

    def hash_opening(self):
        n = self.uint(1)
        if n not in (3, 4):
            raise BadEncoding("slot count")
        slots = tuple(self.take(32) for _ in range(n))
        return dict(n=n, slot_hashes=slots, **self.pq_opening(), salt=self.take(32))

    def signature(self):
        index = self.uint(1)
        if index > 3:
            raise BadEncoding("signature index")
        return dict(index=index, pk=self.take(32), sig=self.take(7856))

    def pair(self):
        return dict(a=self.signature(), b=self.signature())

    def proofs(self, positions):
        proofs = []
        for position in positions:
            proof = self.signature()
            if proof["index"] != position:
                raise BadEncoding("new key proof index")
            proofs.append(proof)
        return tuple(proofs)

    def certificate(self, mode_pq):
        opening = self.pq_opening() if mode_pq else self.hash_opening()
        keys = self.ids()
        positions = [i for i, key in enumerate(keys) if key != ZERO_ID and key not in opening["key_ids"]]
        return dict(
            opening=opening,
            new_key_ids=keys,
            pair=self.pair(),
            new_mask=sum(1 << i for i in positions),
            proofs=self.proofs(positions),
        )

    def module(self, v04):
        return dict(opening=self.pq_opening(), module=self.take(20), module_code_hash=self.take(32),
                    init_policy_hash=ZERO_ID if v04 else self.take(32), pair=self.pair())

    def call(self):
        to = self.take(20)
        size = self.uint(1)
        if size > 32:
            raise BadEncoding("value length")
        value = self.take(size)
        if value.startswith(b"\x00"):
            raise BadEncoding("noncanonical value")
        gas = self.uint(4)
        if not gas:
            raise BadEncoding("zero minimum call gas")
        return dict(to=to, value=int.from_bytes(value, "big"), min_call_gas=gas, data=self.take(self.uint(3)))

    def spend(self):
        # Every five-byte validUntil is grammatical. Zero is refused later as Expired (spec §7.8, §11.1).
        until = self.uint(5)
        opening = self.pq_opening()
        pair = self.pair()
        calls = tuple(self.call() for _ in range(self.uint(1)))
        return dict(valid_until=until, opening=opening, pair=pair, calls=dict(calls=calls))


def decode(data: bytes, *, mode_pq: bool, v04=False):
    reader = Reader(data)
    selector = reader.take(4)
    if selector == CERT:
        fields = dict(certificates=tuple(reader.certificate(mode_pq) for _ in range(reader.count(1))))
    elif selector == MIGRA:
        certificates = tuple(reader.certificate(True) for _ in range(reader.count(0)))
        fields = dict(certificates=certificates, **reader.module(v04))
    elif selector == SPEND:
        fields = reader.spend()
    elif selector == MODULE:
        fields = reader.module(v04)
    else:
        raise BadEncoding("unknown PQ selector")
    if reader.offset != len(data):
        raise BadEncoding("trailing bytes")
    return fields
