// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  NICK, TESTNET_CANDIDATE_MANIFESTS, ZERO_ADDRESS, ZERO_WORD, birthpqDigest, bytesToHex, computePqBirthCommitment,
  checksumAddress, create2Address, encodeBirthSegment, hexToBytes, initHash, keyId, signSlhDsaSha2_128s, slhKeygen, type Hex,
} from "../src/index.js";
import { KNOWN_TEST_INIT_HASHES, TEST_CANDIDATE_IDENTIFIERS } from "../src/deployments.js";
import { verifyAddressClaim, AddressVerificationError } from "../src/verifyAddress.js";

const root = fileURLToPath(new URL("../../", import.meta.url));
const sdk = join(root, "sdk");
const corpus = join(root, "test", "birthpq-vectors");
const python = process.env.GLAUX_VERIFY_ADDRESS_PY ?? join(root, "scripts", "tools", "verify_address.py");
const missingPython = !process.env.GLAUX_VERIFY_ADDRESS_PY && !existsSync(python) && "standalone Python verifier unavailable";
if (missingPython && process.env.CI) throw new Error("CI requires the standalone Python verifier for parity");
const impl = "0x000000000000000000000000000000000000a001";
const hash = initHash(impl);
const manifest = { canonical: true, deployer: NICK, implementation: impl, init_hash: hash };
type Claim = { schema: string; address: Hex; commitment: Hex; birthSegment: Hex; deployment: { accountImpl: Hex; initHash: Hex } };
function claim(segment: Hex, address: Hex, commitment: Hex): Claim {
  return { schema: "glaux.address-claim.v1", address, commitment, birthSegment: segment, deployment: { accountImpl: impl, initHash: hash } };
}
function readHybrids(): Claim[] {
  const files = readdirSync(corpus);
  type Part = Hex | { ref: string; offset?: number; length?: number };
  type Entry = { id: string; hex?: Hex; parts?: Part[] };
  const pool = new Map<string, Entry>();
  for (const file of files.filter(f => /^bytes-\d+\.json$/.test(f))) {
    const rows = JSON.parse(readFileSync(join(corpus, file), "utf8")).entries as Entry[];
    for (const row of rows) pool.set(row.id, row);
  }
  function resolve(part: Part): Hex {
    if (typeof part === "string") return part;
    const row = pool.get(part.ref);
    assert.ok(row);
    const hex = row.hex ?? ("0x" + row.parts!.map(p => resolve(p).slice(2)).join("")) as Hex;
    assert.equal("sha256:" + createHash("sha256").update(hexToBytes(hex)).digest("hex"), part.ref);
    if (part.offset === undefined) return hex;
    return bytesToHex(hexToBytes(hex).subarray(part.offset, part.offset + part.length!));
  }
  const cases = files.filter(f => /^a-n[34]-.*\.json$/.test(f)).map(f => {
    const v = JSON.parse(readFileSync(join(corpus, f), "utf8")).vector;
    return claim(resolve(v.birthSegment), v.account, resolve(v.c));
  });
  assert.equal(cases.length, JSON.parse(readFileSync(join(corpus, "metadata.json"), "utf8")).vector.counts.A);
  return cases;
}
const keys = [0x51, 0x52].map(tag => slhKeygen(new Uint8Array(48).fill(tag)));
const pqPublicKeys = keys.map(k => k.pk);
const committedModule = { initialModule: "0x00000000000000000000000000000000000000c0" as Hex,
  initialModuleCodeHash: `0x${"11".repeat(32)}` as Hex, initPolicyHash: `0x${"22".repeat(32)}` as Hex };
function nativeBirth(module = { initialModule: ZERO_ADDRESS, initialModuleCodeHash: ZERO_WORD, initPolicyHash: ZERO_WORD },
  cloneHash: Hex = hash): Claim {
  const keyIds = [keys[0]!.keyId, ZERO_WORD, ZERO_WORD, keys[1]!.keyId];
  const opening = { n: 0 as const, slotHashes: [], pqEpoch: 1, keyIds, salt: ZERO_WORD,
    ...module };
  const c = computePqBirthCommitment(opening);
  const account = create2Address(c, cloneHash);
  const pqProofs = keys.map((k, i) => {
    const index = i === 0 ? 0 : 3;
    return { index, pk: k.pk, sig: bytesToHex(signSlhDsaSha2_128s(k.sk, birthpqDigest(account, c, index, k.keyId), { deterministic: true })) };
  });
  return claim(bytesToHex(encodeBirthSegment({ opening, curveProofs: [], pqProofs })), account, c);
}
const hybrids = readHybrids();
const native = nativeBirth();
function change(hex: Hex, offset: number): Hex {
  const data = hexToBytes(hex);
  const i = offset < 0 ? data.length + offset : offset;
  data[i] = data[i]! ^ 1;
  return bytesToHex(data);
}
function code(expected: string) {
  return (error: unknown) => error instanceof AddressVerificationError && error.code === expected;
}
function tsCli(input: string | Buffer, ...args: string[]) {
  return spawnSync(process.execPath, ["--import", "tsx", "src/cli/main.ts", "verify-address", "--claim", "-", ...args], { cwd: sdk, input, encoding: "utf8" });
}

test("full verification of every published hybrid birth and sparse, two-key native birth", () => {
  const kinds = new Set<number>();
  for (const c of [...hybrids, native]) {
    const bare = verifyAddressClaim(c, { initHash: hash });
    assert.equal(bare.status, "PARTIAL_VERIFIED");
    assert.deepEqual(bare.unverified, ["independent key expectations"]);
    const expect = { curveKeys: bare.curveKeys, pqPublicKeys: bare.pqPublicKeys.filter((pk): pk is Hex => pk !== null) };
    const cert = verifyAddressClaim(c, { initHash: hash, expect });
    assert.equal(cert.status, "VERIFIED");
    assert.equal(cert.address, c.address);
    assert.equal(cert.commitment, c.commitment);
    assert.equal(cert.proofs_checked, cert.n + cert.m);
    cert.curveKeys.forEach(k => kinds.add(k.kind));
    if (expect.curveKeys.length) {
      const partial = verifyAddressClaim({ ...c, expect }, { initHash: hash, expect: { ...expect, curveKeys: expect.curveKeys.slice(1) } });
      assert.deepEqual(partial.unverified, ["independent key expectations"]);
    }
  }
  assert.deepEqual([...kinds].sort(), [1, 2, 3, 4]);
});

test("full native verification binds every PQ key and each committed module field independently", () => {
  const expect = { pqPublicKeys, ...committedModule };
  const c = { ...nativeBirth(committedModule), expect };
  const verify = (independent: Partial<typeof expect>) => verifyAddressClaim(c, { initHash: hash, expect: independent });
  assert.deepEqual(verify({}).unverified, ["independent key expectations", "independent module expectations"]);
  assert.deepEqual(verify({ ...expect, pqPublicKeys: pqPublicKeys.slice(1) }).unverified, ["independent key expectations"]);
  for (const field of ["initialModule", "initialModuleCodeHash", "initPolicyHash"] as const) {
    const partial: Partial<typeof expect> = { ...expect };
    delete partial[field];
    assert.deepEqual(verify(partial).unverified, ["independent module expectations"]);
  }
  assert.equal(verify(expect).status, "VERIFIED");
});

test("n = 0 BirthSegment lengths with a committed module match the wire format", () => {
  for (const [m, length] of [[2, 16027], [3, 23916], [4, 31805]] as const) {
    const pks = Array.from({ length: m }, (_, i) => bytesToHex(new Uint8Array(32).fill(0x61 + i)));
    const keyIds = Array.from({ length: 4 }, (_, i) => i < m ? keyId(pks[i]!) : ZERO_WORD);
    const opening = { n: 0 as const, slotHashes: [], pqEpoch: 1, keyIds, salt: ZERO_WORD, ...committedModule };
    const pqProofs = pks.map((pk, index) => ({ index, pk, sig: bytesToHex(new Uint8Array(7856)) }));
    assert.equal(encodeBirthSegment({ opening, pqProofs, curveProofs: [] }).length, length);
  }
});

test("partial modes keep every key and deployment binding and check exactly the requested signatures", () => {
  const c = hybrids[0]!;
  const invalid = { ...c, birthSegment: change(c.birthSegment, -1) }; // final classical signature, no reserve
  assert.throws(() => verifyAddressClaim(invalid, { accountImpl: impl }), code("BIRTH_PROOF_INVALID[2]"));
  for (const proofs of ["pq", "none"] as const) {
    assert.equal(verifyAddressClaim(invalid, { proofs, accountImpl: impl }).status, "PARTIAL_VERIFIED");
    assert.throws(() => verifyAddressClaim({ ...native, birthSegment: change(native.birthSegment, 250) }, { proofs }), code("KEY_ID_MISMATCH[0]"));
    assert.throws(() => verifyAddressClaim({ ...native, birthSegment: change(native.birthSegment, 249) }, { proofs }), code("PQ_PROOF_ORDER"));
    assert.throws(() => verifyAddressClaim({ ...native, birthSegment: native.birthSegment + "00" }, { proofs }), code("BAD_ENCODING"));
  }
  const badPq = { ...native, birthSegment: change(native.birthSegment, -1) };
  for (const proofs of ["all", "pq"] as const) {
    assert.throws(() => verifyAddressClaim(badPq, { proofs, initHash: hash }), code("BIRTHPQ_PROOF_INVALID[3]"));
  }
  assert.equal(verifyAddressClaim(badPq, { proofs: "none" }).proofs_checked, 0);
});

test("deployment trust and expectations bind the claim, descriptor and independent sources", () => {
  const descriptor = { schema: "glaux.recovery-descriptor.v1", account: native.address, protocol_version: "0.6.0",
    birth: { segment_bytes: native.birthSegment, commitment: native.commitment, anchor: null },
    deployment: { deployer: NICK, implementation: impl, init_hash: hash }, updates: [], snapshots: [] };
  assert.deepEqual(verifyAddressClaim(descriptor, { manifest }), verifyAddressClaim(native, { manifest }));
  for (const input of [native, descriptor]) {
    assert.deepEqual(verifyAddressClaim(input).unverified, ["independent deployment pin", "independent key expectations"]);
    assert.equal(verifyAddressClaim(input).status, "PARTIAL_VERIFIED");
    assert.throws(() => verifyAddressClaim(input, { address: ZERO_ADDRESS }), code("ACCOUNT_MISMATCH"));
    assert.throws(() => verifyAddressClaim(input, { initHash: ZERO_WORD }), code("INIT_HASH_MISMATCH"));
    assert.throws(() => verifyAddressClaim(input, { deployer: ZERO_ADDRESS }), code("DEPLOYER_MISMATCH"));
    assert.throws(() => verifyAddressClaim(input, { manifest: { ...manifest, implementation: NICK } }), code("INIT_HASH_MISMATCH"));
    assert.throws(() => verifyAddressClaim(input, { expect: { initialModule: NICK } }), code("INITIALMODULE_MISMATCH"));
    assert.throws(() => verifyAddressClaim(input, { expect: { pqPublicKeys: [ZERO_WORD] } }), code("EXPECTED_PQ_KEY_ABSENT"));
  }
  const candidate = { ...manifest, canonical: false };
  assert.throws(() => verifyAddressClaim(native, { manifest: candidate }), code("NONCANONICAL_MANIFEST"));
  assert.equal(verifyAddressClaim(native, { manifest: candidate, allowNonCanonical: true }).status, "PARTIAL_VERIFIED");
  assert.equal(verifyAddressClaim(native, { manifest: candidate, allowNonCanonical: true, initHash: hash, expect: { pqPublicKeys } }).status, "VERIFIED");
  for (const { addresses } of Object.values(TESTNET_CANDIDATE_MANIFESTS)) {
    for (const pins of [{ implementation: addresses.I }, { init_hash: initHash(addresses.I) }]) {
      assert.throws(() => verifyAddressClaim(native, { manifest: { canonical: true, ...pins }, allowNonCanonical: true }), code("NONCANONICAL_MANIFEST"));
    }
  }
  const dag = readFileSync(join(root, "deploy", "glaux-k1-testnet-candidate.json"), "utf8");
  const wrongRole = { ...descriptor, deployment: { ...descriptor.deployment, entry: ZERO_ADDRESS } };
  assert.throws(() => verifyAddressClaim(wrongRole, { manifest: dag, allowNonCanonical: true }), code("MANIFEST_ADDRESS_MISMATCH[Entry]"));
  assert.throws(() => verifyAddressClaim({ ...native, unexpected: true }), code("BAD_INPUT"));
  const duplicate = JSON.stringify(native).replace('"accountImpl":', `"accountImpl":"${impl}","accountImpl":`);
  assert.throws(() => verifyAddressClaim(duplicate), code("BAD_INPUT"));
});

const KNOWN_TEST_HASHES: readonly Hex[] = [
  "0xbd6395082d01ccc117201e039861fec195ca8abc740682d61df84285839a6ce6", // v0.6.0 candidate
  "0x1d5c6df05a9a8e4d1cc106e752f92a7f1b0a1289804033a861ee312b9c440da3", // superseded v0.6.0 draft (a31ce15)
  "0xe7aa4c93f7865c4eabfa5d1c7c58b2daea3024f58bb060142f3e83c6b274bd7a", // v0.5.0 candidate
  "0xe69d9c52a1a0b2399091e19a04441cd563c78e1dba278dd28cebdb5b5e428952", // v0.4.0 Sepolia candidate
  "0x8447dabf3bee9808548b9786b3c393767b54c849979d11fe8a23300f36d0efe9", // pre-v0.4.0 Sepolia candidate
];
const draftImpl: Hex = "0x30c249e6bff8bde41599f3510227ce45d6182345";
const draftEntry: Hex = "0x57cb5161a4b22cb8cecb3766b185e12aa990370f";
const draftRuntime: Hex = "0xb6eadb92bcecc61d66f7b5eaa05a9b1d6b9f89cfcabefc7088625caf1afe6738";
const preV040Impl: Hex = "0x1a999ba7d65eb904f8ff6769dbab16c02bcb27b7";
const preV040Entry: Hex = "0x8075ec877039ba54ae3931c98c6f2014e0e18ede";
/** Minimal manifests that carry a superseded test candidate, by `implementation` and by `init_hash`. */
const supersededPins = [
  { implementation: draftImpl }, { init_hash: KNOWN_TEST_HASHES[1]! },
  { implementation: preV040Impl }, { init_hash: KNOWN_TEST_HASHES[4]! },
] as const;

/**
 * A full manifest whose addresses are CREATE2-consistent but unrelated to every published deployment, except for the
 * runtime code hash of `I`, which the caller chooses. The address of a node is bound to its salt, so a known address
 * cannot be placed in a consistent manifest: the runtime hash of `I` is the one known identifier that can.
 */
function syntheticManifest(canonical: boolean, runtimeI: Hex) {
  const word = (n: number): Hex => `0x${n.toString(16).padStart(64, "0")}`;
  const spec: readonly (readonly [string, string, readonly string[]])[] = [
    ["F", "P256Verifier", []], ["V", "GlauxSlhVerifier", []], ["C", "GlauxChecks", ["F", "V"]],
    ["R", "GlauxCold", ["F", "C"]], ["I", "GlauxAccount", ["F", "R", "C"]], ["E", "GlauxEntry", ["I"]],
  ];
  const address: Record<string, Hex> = {};
  const nodes = spec.map(([role, contract, dependencies], i) => {
    const salt = word(0x5a17 + i);
    const initcode_keccak = word(0x1c0de + i);
    address[role] = create2Address(salt, initcode_keccak, NICK);
    return { role, contract, address: address[role]!, args: dependencies.map(d => address[d]!), salt, initcode_keccak,
      runtime_codehash: role === "I" ? runtimeI : word(0xc0de + i) };
  });
  const runtime = (role: string) => nodes.find(n => n.role === role)!.runtime_codehash;
  const embedded = { GlauxAccount: true };
  return {
    schema: "create2-dag-manifest/1", canonical, deployable: true, deployer: NICK,
    addresses: { F: address.F!, V: address.V!, C: address.C!, R: address.R!, I: address.I!, Entry: address.E! },
    nick_dag: { deployer: NICK, nodes },
    pins: {
      CHECKS_HASH: { value: runtime("C"), embedded_in: embedded }, COLD_HASH: { value: runtime("R"), embedded_in: embedded },
      P256_SOFT_HASH: { value: runtime("F"), embedded_in: embedded }, SLH_VERIFIER_HASH: { value: runtime("V"), embedded_in: embedded },
    },
    checks_hash: { mode: canonical ? "canonical" : "pre-canonical" },
  };
}
const freshRuntime: Hex = `0x${"ab".repeat(32)}`;

test("every superseded test candidate stays on the permanent known-deployment lists", () => {
  assert.equal(KNOWN_TEST_INIT_HASHES.size, KNOWN_TEST_HASHES.length);
  for (const known of KNOWN_TEST_HASHES) assert.ok(KNOWN_TEST_INIT_HASHES.has(known), known);
  assert.equal(initHash(draftImpl), KNOWN_TEST_HASHES[1]);
  assert.equal(initHash(preV040Impl), KNOWN_TEST_HASHES[4]);
  for (const id of [draftImpl, draftEntry, draftRuntime, preV040Impl, preV040Entry]) assert.ok(TEST_CANDIDATE_IDENTIFIERS.has(id), id);
  for (const { addresses } of Object.values(TESTNET_CANDIDATE_MANIFESTS)) {
    assert.ok(KNOWN_TEST_INIT_HASHES.has(initHash(addresses.I)));
    assert.ok(TEST_CANDIDATE_IDENTIFIERS.has(addresses.I) && TEST_CANDIDATE_IDENTIFIERS.has(addresses.Entry));
  }
});

test("minimal and full canonical manifests carrying a superseded test candidate are rejected", () => {
  for (const pins of supersededPins) {
    const minimal = { canonical: true, ...pins };
    assert.throws(() => verifyAddressClaim(native, { manifest: minimal }), code("NONCANONICAL_MANIFEST"));
    assert.throws(() => verifyAddressClaim(native, { manifest: minimal, allowNonCanonical: true }), code("NONCANONICAL_MANIFEST"));
    assert.throws(() => verifyAddressClaim(native, { manifest: JSON.stringify(minimal), allowNonCanonical: true }), code("NONCANONICAL_MANIFEST"));
  }
  const known = (error: unknown) => error instanceof AddressVerificationError && /known non-canonical test deployment/.test(error.message);
  const control = syntheticManifest(true, freshRuntime);
  const birth = nativeBirth(undefined, initHash(control.addresses.I));
  assert.equal(verifyAddressClaim(birth.birthSegment, { manifest: control }).status, "PARTIAL_VERIFIED");
  const draft = syntheticManifest(true, draftRuntime);
  assert.throws(() => verifyAddressClaim(birth.birthSegment, { manifest: draft }), known);
  assert.throws(() => verifyAddressClaim(birth.birthSegment, { manifest: draft, allowNonCanonical: true }), known);
  // The same identifiers describe a candidate, not a canonical deployment, when the manifest says so.
  const candidate = syntheticManifest(false, draftRuntime);
  assert.equal(verifyAddressClaim(birth.birthSegment, { manifest: candidate, allowNonCanonical: true }).status, "PARTIAL_VERIFIED");
});

function pyVerify(manifest: unknown, input: string, ...flags: string[]) {
  const dir = mkdtempSync(join(tmpdir(), "glaux-known-"));
  try {
    const file = join(dir, "manifest.json");
    writeFileSync(file, JSON.stringify(manifest));
    return spawnSync(process.env.GLAUX_PYTHON || "python3", ["-I", "-S", python, "--claim", "-", "--manifest", file, ...flags, "--json"],
      { input, encoding: "utf8" });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("Python and the SDK bind every chain and enforce full manifest encodings", { skip: missingPython }, () => {
  const full = syntheticManifest(true, freshRuntime);
  const init = initHash(full.addresses.I);
  const segment = nativeBirth(undefined, init).birthSegment;
  const verify = (manifest: unknown) => verifyAddressClaim(segment, { manifest, allowNonCanonical: true });
  const python = (manifest: unknown) => pyVerify(manifest, segment, "--allow-non-canonical");
  function reject(manifest: unknown, reason: string | RegExp) {
    const py = python(manifest);
    if (typeof reason === "string") {
      assert.throws(() => verify(manifest), code(reason));
      assert.equal(py.status, 1, py.stderr || py.stdout);
      assert.equal(JSON.parse(py.stdout).error, reason);
    } else {
      assert.throws(() => verify(manifest), reason);
      assert.equal(py.status, 2, py.stderr || py.stdout);
      assert.match(JSON.parse(py.stdout).error, reason);
    }
  }

  const first = { chain_id: 84532, date: "2026-12-10", nick: NICK, init_hash: init };
  const second = { ...first, chain_id: 421614 };
  for (const canonical of [true, false]) {
    const base = { ...syntheticManifest(canonical, freshRuntime), chains: { first, second } };
    for (const [field, value, reason] of [
      ["implementation", ZERO_ADDRESS, "IMPLEMENTATION_MISMATCH"],
      ["accountImpl", ZERO_ADDRESS, "IMPLEMENTATION_MISMATCH"],
      ["deployer", ZERO_ADDRESS, "DEPLOYER_MISMATCH"],
      ["initHash", ZERO_WORD, "INIT_HASH_MISMATCH"],
    ] as const) {
      reject({ ...base, chains: { first, second: { ...second, [field]: value } } }, reason);
      reject({ ...base, [field === "deployer" ? "nick" : field]: value }, reason);
    }
  }

  const withC = (C: string) => ({ ...full, addresses: { ...full.addresses, C } });
  const checksum = checksumAddress(full.addresses.C);
  for (const control of [full, withC(checksum)]) {
    const py = python(control);
    assert.equal(py.status, 0, py.stderr || py.stdout);
    assert.equal(JSON.parse(py.stdout).status, verify(control).status);
  }
  reject(withC(checksum.replace(/[a-f]/, c => c.toUpperCase())), /addresses\.C has an invalid EIP-55 checksum/);
  const pin = full.pins.COLD_HASH;
  const digits = pin.value.slice(2);
  for (const value of [digits, "0x" + digits.toUpperCase()]) {
    reject({ ...full, pins: { ...full.pins, COLD_HASH: { ...pin, value } } }, /pins\.COLD_HASH\.value/);
  }
  const { canonical, ...missing } = full;
  reject(missing, /canonical must be a boolean/);
  reject({ implementation: full.addresses.I }, /canonical must be a boolean/);
});

test("the Python verifier rejects the same superseded test candidates as the SDK", { skip: missingPython }, () => {
  const refused = (py: ReturnType<typeof pyVerify>, name: string) => {
    assert.notEqual(py.status, 0, `${name}: ${py.stdout}`);
    assert.match(JSON.parse(py.stdout).error, /KNOWN_TEST_DEPLOYMENT/, name);
  };
  for (const pins of supersededPins) {
    const known = "implementation" in pins ? initHash(pins.implementation) : pins.init_hash;
    const birth = nativeBirth(undefined, known);
    const name = JSON.stringify(pins);
    refused(pyVerify({ canonical: true, ...pins }, birth.birthSegment), name);
    refused(pyVerify({ canonical: true, ...pins }, birth.birthSegment, "--allow-non-canonical"), name);
    // Control: the same minimal shape is accepted when the manifest is a candidate, so only the label is at fault.
    const accepted = pyVerify({ canonical: false, ...pins }, birth.birthSegment, "--allow-non-canonical");
    assert.equal(accepted.status, 0, `${name}: ${accepted.stderr || accepted.stdout}`);
  }
  const control = syntheticManifest(true, freshRuntime);
  const birth = nativeBirth(undefined, initHash(control.addresses.I));
  const fresh = pyVerify(control, birth.birthSegment);
  assert.equal(fresh.status, 0, fresh.stderr || fresh.stdout);
  assert.equal(JSON.parse(fresh.stdout).status, verifyAddressClaim(birth.birthSegment, { manifest: control }).status);
  refused(pyVerify(syntheticManifest(true, draftRuntime), birth.birthSegment), "full manifest, draft runtime hash of I");
  refused(pyVerify(syntheticManifest(true, draftRuntime), birth.birthSegment, "--allow-non-canonical"), "full, opted in");
  const candidate = pyVerify(syntheticManifest(false, draftRuntime), birth.birthSegment, "--allow-non-canonical");
  assert.equal(candidate.status, 0, candidate.stderr || candidate.stdout);
});

test("CLI accepts binary, hex and JSON on stdin and preserves full, partial and failing exit codes", () => {
  for (const input of [Buffer.from(hexToBytes(native.birthSegment)), native.birthSegment, JSON.stringify(native)]) {
    const r = tsCli(input, "--account-impl", impl, "--address", native.address, ...pqPublicKeys.flatMap(pk => ["--expect-pq-pk", pk]), "--json");
    assert.equal(r.status, 0, r.stderr || r.stdout);
    assert.equal(JSON.parse(r.stdout).status, "VERIFIED");
  }
  const partial = tsCli(JSON.stringify(native), "--proofs", "pq");
  assert.equal(partial.status, 0);
  assert.match(partial.stdout, /PARTIAL_VERIFIED/);
  assert.doesNotMatch(partial.stdout, /\bVERIFIED\b/);
  const wrong = tsCli(JSON.stringify(native), "--init-hash", ZERO_WORD, "--json");
  assert.equal(wrong.status, 1);
  assert.equal(JSON.parse(wrong.stdout).error, "INIT_HASH_MISMATCH");
  assert.equal(tsCli("{}", "--json").status, 2);
});

test("the Python verifier agrees on a full deployment manifest, its descriptor roles and a corrupt DAG", { skip: missingPython }, () => {
  const candidate = TESTNET_CANDIDATE_MANIFESTS["0.6.0"];
  const a = candidate.addresses;
  const candidateHash = initHash(a.I);
  const birth = nativeBirth(undefined, candidateHash);
  const full = { entry: a.Entry, cold: a.R, checks: a.C, p256_soft: a.F, slh_verifier: a.V };
  const descriptor = (conflict: Record<string, string> = {}) => ({ schema: "glaux.recovery-descriptor.v1", account: birth.address,
    protocol_version: "0.6.0", birth: { segment_bytes: birth.birthSegment, commitment: birth.commitment, anchor: null },
    deployment: { deployer: NICK, implementation: a.I, init_hash: candidateHash, ...full, ...conflict }, updates: [], snapshots: [] });
  // The deployment file spells addresses in EIP-55 case: corrupt a lowercase copy so only the DAG disagrees.
  const tweak = (value: string) => { const lower = value.toLowerCase(); return lower.slice(0, -1) + (lower.endsWith("0") ? "1" : "0"); };
  type Dag = {
    deployable: boolean;
    nick_dag: { nodes: { salt: string; initcode_keccak: string; runtime_codehash: string; args: string[] }[] };
    pins: { COLD_HASH: { value: string } };
    checks_hash: { addresses: { C: string } };
    steps: { calldata: string }[];
  };
  const corrupt = (edit: (manifest: Dag) => void): string => {
    const manifest = JSON.parse(readFileSync(join(root, "deploy", "glaux-k1-testnet-candidate.json"), "utf8")) as Dag;
    edit(manifest);
    return JSON.stringify(manifest);
  };
  const valid = readFileSync(join(root, "deploy", "glaux-k1-testnet-candidate.json"), "utf8");
  const dir = mkdtempSync(join(tmpdir(), "glaux-manifest-"));
  try {
    // The last member is the reason the Python verifier must give, so that no case passes for an unrelated failure.
    const cases: readonly (readonly [string, string, ReturnType<typeof descriptor>, string | undefined, RegExp?])[] = [
      ["valid candidate", valid, descriptor(), undefined],
      ["conflicting entry", valid, descriptor({ entry: ZERO_ADDRESS }), "MANIFEST_ADDRESS_MISMATCH[Entry]"],
      ["conflicting cold", valid, descriptor({ cold: ZERO_ADDRESS }), "MANIFEST_ADDRESS_MISMATCH[R]"],
      ["corrupt salt", corrupt(m => { m.nick_dag.nodes[0]!.salt = tweak(m.nick_dag.nodes[0]!.salt); }), descriptor(), ""],
      ["corrupt creation hash", corrupt(m => { m.nick_dag.nodes[4]!.initcode_keccak = tweak(m.nick_dag.nodes[4]!.initcode_keccak); }), descriptor(), ""],
      ["corrupt args", corrupt(m => { m.nick_dag.nodes[2]!.args[0] = tweak(m.nick_dag.nodes[2]!.args[0]!); }), descriptor(), ""],
      ["checks runtime hash disagrees with its pin",
        corrupt(m => { m.nick_dag.nodes[2]!.runtime_codehash = tweak(m.nick_dag.nodes[2]!.runtime_codehash); }),
        descriptor(), "", /MANIFEST_PIN_MISMATCH\[CHECKS_HASH\]/],
      ["invalid creation calldata of the account implementation",
        corrupt(m => { m.steps[4]!.calldata = tweak(m.steps[4]!.calldata); }), descriptor(), "", /MANIFEST_STEP_MISMATCH\[4\]\.calldata/],
      ["corrupt cold pin", corrupt(m => { m.pins.COLD_HASH.value = tweak(m.pins.COLD_HASH.value); }),
        descriptor(), "", /MANIFEST_PIN_MISMATCH\[COLD_HASH\]/],
      ["not deployable", corrupt(m => { m.deployable = false; }), descriptor(), "", /deployable/],
      ["conflicting build section address", corrupt(m => { m.checks_hash.addresses.C = tweak(m.checks_hash.addresses.C); }),
        descriptor(), "", /CHECKS_HASH_ADDRESS_MISMATCH\[C\]/],
    ];
    cases.forEach(([name, manifest, claimInput, expected, reason], index) => {
      const file = join(dir, `manifest-${index}.json`);
      writeFileSync(file, manifest);
      const py = spawnSync(process.env.GLAUX_PYTHON || "python3", ["-I", "-S", python, "--claim", "-", "--manifest", file, "--allow-non-canonical", "--json"],
        { input: JSON.stringify(claimInput, null, 1), encoding: "utf8" });
      const run = () => verifyAddressClaim(claimInput, { manifest, allowNonCanonical: true });
      if (expected === undefined) {
        assert.equal(py.status, 0, `${name}: ${py.stderr || py.stdout}`);
        assert.equal(run().status, JSON.parse(py.stdout).status, name);
      } else {
        assert.notEqual(py.status, 0, name);
        assert.throws(run, error => error instanceof Error && (expected === "" || (error as AddressVerificationError).code === expected), name);
        if (expected !== "") assert.equal(JSON.parse(py.stdout).error, expected, name);
        if (reason !== undefined) assert.match(JSON.parse(py.stdout).error, reason, name);
      }
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the Python verifier independently agrees on the entire birth corpus", { skip: missingPython }, () => {
  for (const c of [...hybrids, native]) {
    const output = spawnSync(process.env.GLAUX_PYTHON || "python3", ["-I", "-S", python, "--claim", "-", "--init-hash", hash, "--json"],
      { input: JSON.stringify(c), encoding: "utf8" });
    assert.equal(output.status, 0, output.stderr || output.stdout);
    const { elapsed_ms, ...certificate } = JSON.parse(output.stdout);
    assert.ok(typeof elapsed_ms === "number");
    assert.deepEqual(verifyAddressClaim(c, { initHash: hash }), certificate);
  }
  for (const [birth, args, expected] of [
    [native, ["--proofs", "none"], 0], [hybrids[4]!, ["--proofs", "pq"], 0],
    [native, ["--address", ZERO_ADDRESS], 1], [{ ...native, birthSegment: change(native.birthSegment, 249) }, [], 1],
    [{ ...native, birthSegment: change(native.birthSegment, 250) }, [], 1],
    [{ ...native, birthSegment: change(native.birthSegment, -1) }, [], 1],
    [native, ["--address", native.address, ...pqPublicKeys.flatMap(pk => ["--expect-pq-pk", pk])], 0],
  ] as const) {
    const input = JSON.stringify(birth);
    const flags = ["--json", "--init-hash", hash, ...args];
    const ts = tsCli(input, ...flags);
    const py = spawnSync(process.env.GLAUX_PYTHON || "python3", ["-I", "-S", python, "--claim", "-", ...flags], { input, encoding: "utf8" });
    assert.equal(ts.status, expected, ts.stderr || ts.stdout);
    assert.equal(py.status, expected, py.stderr || py.stdout);
    // Both programs measure their own elapsed time. All remaining bytes must match.
    const stable = (s: string) => s.replace(/"elapsed_ms": [0-9.]+/, '"elapsed_ms": 0');
    assert.equal(stable(ts.stdout), stable(py.stdout));
  }
});
