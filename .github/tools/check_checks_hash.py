#!/usr/bin/env python3
"""Verify canonical constructor codehash pins and the release manifest."""

import argparse
import json
import re
import sys
from pathlib import Path

PINS = {"CHECKS_HASH": "GlauxCold", "COLD_HASH": "GlauxAccount"}
IMPORTS = {"CHECKS_HASH": "GlauxChecksHash", "COLD_HASH": "GlauxColdHash"}
ROLES = {"GlauxChecks": {"F", "V"}, "GlauxCold": {"F", "C", "R"}}
TOKEN = re.compile(
    r"""//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|"""
    r"0[xX][\w$]+|[A-Za-z_$][\w$]*|==|\S",
    re.S,
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_json(read, path):
    def unique_pairs(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), f"{path}: duplicate JSON key")
        return result

    return json.loads(read(path), object_pairs_hook=unique_pairs)


def hex_bytes(value, location, size=None):
    require(isinstance(value, str) and re.fullmatch(r"0x(?:[0-9a-fA-F]{2})+", value), f"{location}: invalid hex")
    data = bytes.fromhex(value[2:])
    require(size is None or len(data) == size, f"{location}: invalid length")
    require(any(data), f"{location}: zero placeholder")
    return data


def bytecode(record, location):
    require(not record.get("linkReferences"), f"{location}: unresolved links")
    return hex_bytes(record["object"], location)


def materialize(name, record, roles, addresses):
    refs = record["immutableReferences"]
    require(
        isinstance(roles, dict)
        and isinstance(refs, dict)
        and set(roles) == set(refs)
        and len(roles) == len(ROLES[name])
        and set(roles.values()) == ROLES[name],
        f"{name}: immutable binding mismatch",
    )
    code = bytearray(bytecode(record, name))
    occupied = set()
    for ref, role in sorted(roles.items()):
        spans = refs[ref]
        require(isinstance(spans, list) and spans, f"{name}: missing immutable {ref}")
        for span in spans:
            start, length = span["start"], span["length"]
            require(
                type(start) is int and type(length) is int and length == 32 and 0 <= start <= len(code) - length,
                f"{name}: invalid immutable span",
            )
            indices = set(range(start, start + length))
            require(
                not (indices & occupied) and not any(code[start : start + length]),
                f"{name}: overlapping or nonzero immutable slot",
            )
            occupied.update(indices)
            code[start : start + length] = addresses[role].rjust(length, b"\0")
    return bytes(code)


def select(record, path):
    require(isinstance(path, list) and path, "invalid lock selector")
    for key in path:
        require(type(key) is str or (type(key) is int and key >= 0), "invalid lock key")
        record = record[key]
    return record


def check_pins(read, sources, extras, pins):
    expected = {f"src/{name}.sol": {pin} for pin, name in PINS.items()}
    for path, names in extras.items():
        p = Path(path)
        require(
            p.parts[:1] == ("test",)
            and ".." not in p.parts
            and p.suffix == ".sol"
            and isinstance(names, list)
            and names
            and set(names) <= PINS.keys(),
            f"{path}: invalid fixture configuration",
        )
        expected[path] = set(names)
    imports = {f"test/size/{test}.t.sol": pin for pin, test in IMPORTS.items()}
    imports["src/GlauxAccount.sol"] = "CHECKS_HASH"
    for path in sorted(set(sources) | expected.keys() | imports.keys()):
        tokens = [t for t in TOKEN.findall(read(path)) if not t.startswith(("//", "/*"))]
        if path in imports:
            pin = imports[path]
            prefix = "./" if path.startswith("src/") else "../../src/"
            target = f'"{prefix}{PINS[pin]}.sol"'
            statement = ["import", "{", pin, "}", "from", target, ";"]
            require(
                sum(tokens[i : i + 7] == statement for i in range(len(tokens))) == 1, f"{path}: import drift for {pin}"
            )
        found = []
        for i, pin in enumerate(tokens):
            if pin not in pins or (tokens[i + 1 : i + 2] != ["="] and tokens[max(0, i - 1) : i] != ["constant"]):
                continue
            rhs = tokens[i + 1 : i + 4]
            require(
                tokens[max(0, i - 2) : i] == ["bytes32", "constant"]
                and len(rhs) == 3
                and rhs[0] == "="
                and rhs[2] == ";",
                f"{path}: literal drift for {pin}",
            )
            digest = hex_bytes(rhs[1], f"{path} {pin}", 32)
            require(digest.hex() == pins[pin][2:], f"{path}: literal drift for {pin}")
            found.append(pin)
        require(sorted(found) == sorted(expected.get(path, set())), f"{path}: missing, extra or duplicate pin")


def build_section(read, sources, config, keccak):
    addresses = {role: hex_bytes(config["addresses"][role], role, 20) for role in "FVCR"}
    require(len(set(addresses.values())) == 4, "canonical addresses must be distinct")
    lock = read_json(read, "codehash.lock")
    records, creation, pins = {}, {}, {}
    fields = config["lock_fields"]
    require(fields["creation"] != fields["runtime"], "lock fields must differ")
    for name in (*ROLES, "GlauxAccount"):
        path = f"out/{name}.sol/{name}.json"
        try:
            art = read_json(read, path)
            capture = f"out/k1/{name}.runtime.hex"
            runtime = hex_bytes(read(capture).strip(), capture)
        except FileNotFoundError as error:
            raise ValueError(f"{error.filename or error}: missing artifact") from error
        creation[name] = bytecode(art["bytecode"], name)
        if name in ROLES:
            require(
                runtime == materialize(name, art["deployedBytecode"], config["immutables"][name], addresses),
                f"{name}: runtime mismatch",
            )
        values = {"creation": keccak(creation[name]), "runtime": keccak(runtime)}
        entry = select(lock, config["lock_records"][name])
        require(entry["canonical"] is True, f"{name}: noncanonical lock entry")
        for field, digest in values.items():
            value = select(entry, fields[field])
            if isinstance(value, str) and not value.startswith("0x"):
                value = "0x" + value
            pinned = hex_bytes(value, f"codehash.lock {name} {field}", 32)
            require(pinned.hex() == digest[2:], f"codehash.lock: {name} {field} mismatch")
        records[name] = values
    for pin, target, owners in (
        ("CHECKS_HASH", "GlauxChecks", ("GlauxCold", "GlauxAccount")),
        ("COLD_HASH", "GlauxCold", ("GlauxAccount",)),
    ):
        pins[pin] = records[target]["runtime"]
        for owner in owners:
            require(bytes.fromhex(pins[pin][2:]) in creation[owner], f"{owner}: {pin} initcode drift")
    check_pins(read, sources, config["fixture_literals"], pins)
    return {
        "checks_hash": {
            "version": 1,
            "addresses": {k: "0x" + v.hex() for k, v in addresses.items()},
            "contracts": records,
            "pins": pins,
        }
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--manifest", type=Path)
    mode.add_argument("--emit", action="store_true")
    args = parser.parse_args()
    try:
        from Crypto.Hash import keccak

        def read(path):
            return Path(path).read_text(encoding="utf-8")

        sources = [p.as_posix() for p in Path("src").rglob("*.sol")]
        section = build_section(
            read,
            sources,
            read_json(read, args.config),
            lambda data: "0x" + keccak.new(digest_bits=256, data=data).hexdigest(),
        )
        if args.manifest:
            saved = read_json(read, args.manifest)["checks_hash"]
            section = section["checks_hash"]
            require(
                json.dumps(saved, sort_keys=True) == json.dumps(section, sort_keys=True), "manifest: checks_hash drift"
            )
        print("check_checks_hash: OK" if args.manifest else json.dumps(section, indent=2, sort_keys=True))
    except (ImportError, OSError, ValueError, KeyError, TypeError, IndexError, AttributeError) as error:
        print(f"check_checks_hash: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
