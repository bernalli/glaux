// SPDX-License-Identifier: MIT

import { p256 } from "@noble/curves/nist";
import { assertHex, bytesToHex, isBytes, type Hex } from "./bytes.js";
import {
  ByteReader, PQ_SIG_LEN, birthCommitment, decodeBirthSegment, readCurveKey, readCurveSig,
  type BirthSegment, type CurveKey,
} from "./codec/index.js";
import { commitX, create2Address, initHash, keyId, pqRoot, slotHash, slotMaterialLength } from "./commitment.js";
import { EMPTY_CODE_HASH, KIND_SECP256K1_EIP712, NICK, ZERO_ADDRESS, ZERO_WORD } from "./constants.js";
import { CANDIDATE_INIT_HASH, V040_CANDIDATE_INIT_HASH, V050_CANDIDATE_INIT_HASH, loadDeploymentManifest } from "./deployments.js";
import { birthStructHash, birthpqDigest, wrap } from "./digests.js";
import { NonCanonicalManifestError } from "./errors.js";
import { DESCRIPTOR_SCHEMA, JsonScanner } from "./recovery/descriptor.js";
import { verifyCurveSig, verifyPqSig } from "./signers/index.js";

export type BirthProofMode = "all" | "pq" | "none";
export interface AddressExpectations {
  readonly curveKeys?: readonly CurveKey[];
  readonly pqPublicKeys?: readonly Hex[];
  readonly initialModule?: Hex;
  readonly initialModuleCodeHash?: Hex;
  readonly initPolicyHash?: Hex;
}
export interface VerifyAddressOptions {
  readonly proofs?: BirthProofMode;
  /** Independently obtained deployment manifest or explicit deployment parameters. */
  readonly manifest?: unknown;
  readonly allowNonCanonical?: boolean;
  readonly initHash?: Hex;
  readonly accountImpl?: Hex;
  readonly deployer?: Hex;
  readonly address?: Hex;
  /** Independently obtained keys and committed module fields required for full birth verification. */
  readonly expect?: AddressExpectations;
}

export class AddressVerificationError extends Error {
  constructor(readonly code: string, readonly exitCode: 1 | 2, message = code) {
    super(message);
    this.name = "AddressVerificationError";
  }
}
function finding(code: string): never { throw new AddressVerificationError(code, 1); }
function bad(message: string): never { throw new AddressVerificationError("BAD_INPUT", 2, message); }

type Fields = Record<string, unknown>;
function record(value: unknown, name: string, allowed?: string[]): Fields {
  if (typeof value !== "object" || value === null || Array.isArray(value) ||
      (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) {
    bad(`${name} must be a JSON object`);
  }
  if (allowed && Reflect.ownKeys(value).some(k => typeof k !== "string" || !allowed.includes(k))) {
    bad(`unknown field in ${name}`);
  }
  return Object.assign(Object.create(null) as Fields, value);
}
/** Both machine interfaces accept prefixed or bare, even-length hex. */
export function hexValue(value: unknown, name: string, size?: number): Hex {
  if (typeof value !== "string" || !/^(?:0x)?(?:[0-9a-fA-F]{2})+$/.test(value)) bad(`invalid hexadecimal ${name}`);
  return assertHex("0x" + value.replace(/^0x/, "").toLowerCase(), name, size);
}
function optionalHex(value: unknown, name: string, size: number): Hex | undefined {
  return value === undefined ? undefined : hexValue(value, name, size);
}
function list(value: unknown, name: string): readonly unknown[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) bad(`${name} must be an array`);
  return value;
}
function expectations(raw: unknown) {
  const value = record(raw === undefined ? {} : raw, "expect", ["curveKeys", "pqPublicKeys", "initialModule", "initialModuleCodeHash", "initPolicyHash"]);
  const curveKeys = list(value.curveKeys, "curveKeys").map(item => {
    const k = record(item, "curveKeys entry", ["kind", "key"]);
    if (typeof k.kind !== "bigint" && typeof k.kind !== "number") bad("kind must be an integer");
    const kind = Number(k.kind);
    return { kind, key: hexValue(k.key, "curveKey", slotMaterialLength(kind)) };
  });
  return {
    curveKeys, pqPublicKeys: list(value.pqPublicKeys, "pqPublicKeys").map(pk => hexValue(pk, "pqPublicKey", 32)),
    initialModule: optionalHex(value.initialModule, "initialModule", 20),
    initialModuleCodeHash: optionalHex(value.initialModuleCodeHash, "initialModuleCodeHash", 32),
    initPolicyHash: optionalHex(value.initPolicyHash, "initPolicyHash", 32),
  };
}
interface Claim {
  segment: Hex;
  address?: Hex | undefined;
  commitment?: Hex | undefined;
  deployment?: Fields;
  expect?: unknown;
  descriptor?: Fields;
}
function claimInput(input: unknown): Claim {
  if (isBytes(input)) return { segment: bytesToHex(input) };
  if (typeof input === "string") {
    const text = input.trim();
    if (/^(?:0x)?[0-9a-fA-F]+$/.test(text)) return { segment: hexValue(text, "birthSegment") };
    input = new JsonScanner(text).document();
  }
  const doc = record(input, "claim");
  if (doc.schema === DESCRIPTOR_SCHEMA) {
    record(doc, "descriptor", ["schema", "protocol_version", "account", "birth", "deployment", "updates", "pq_changes", "snapshots", "migra"]);
    const d = record(doc.deployment, "deployment", ["deployer", "implementation", "init_hash", "entry", "cold", "checks", "p256_soft", "slh_verifier"]);
    const b = record(doc.birth, "birth", ["commitment", "segment_bytes", "anchor"]);
    return { address: hexValue(doc.account, "account", 20), segment: hexValue(b.segment_bytes, "segment_bytes"),
      commitment: hexValue(b.commitment, "commitment", 32), descriptor: d,
      deployment: { accountImpl: hexValue(d.implementation, "implementation", 20), initHash: hexValue(d.init_hash, "init_hash", 32), deployer: d.deployer } };
  }
  if (doc.schema !== "glaux.address-claim.v1") bad("unsupported claim schema");
  record(doc, "claim", ["schema", "address", "birthSegment", "commitment", "deployment", "expect"]);
  return { address: hexValue(doc.address, "address", 20), segment: hexValue(doc.birthSegment, "birthSegment"),
    commitment: optionalHex(doc.commitment, "commitment", 32), expect: doc.expect,
    deployment: record(doc.deployment === undefined ? {} : doc.deployment, "deployment", ["accountImpl", "initHash", "deployer"]) };
}
function agree(code: string, ...values: (Hex | undefined)[]): Hex | undefined {
  const supplied = values.filter((v): v is Hex => v !== undefined);
  if (new Set(supplied).size > 1) finding(code);
  return supplied[0];
}

/** Classify rejected headers and proof order using the same fixed-width grammar as the codec. */
function inspectBirth(data: Hex) {
  const r = new ByteReader(data, "birth");
  const n = r.uint8();
  if (n !== 0 && n !== 3 && n !== 4) finding("BAD_ENCODING");
  r.bytes(n * 32);
  const epoch = r.uint32();
  const ids = Array.from({ length: 4 }, () => r.hex32());
  const positions = ids.flatMap((id, i) => id === ZERO_WORD ? [] : [i]);
  if (epoch !== (positions.length === 0 ? 0 : 1)) finding("PQ_EPOCH_RULE");
  if (new Set(positions.map(i => ids[i])).size !== positions.length) finding("DUPLICATE_KEY_ID");
  if (r.hex32() !== ZERO_WORD) finding("SALT_NONZERO");
  if (n === 0) {
    if (positions.length < 2) finding("PQ_QUORUM_BELOW_TWO");
    const module = r.address();
    const hash = r.hex32();
    const policy = r.hex32();
    if ((module === ZERO_ADDRESS) !== (hash === ZERO_WORD) || hash === EMPTY_CODE_HASH) finding("MODULE_PAIR_INVALID");
    if (module === ZERO_ADDRESS && policy !== ZERO_WORD) finding("INIT_POLICY_WITHOUT_MODULE");
  }
  return { r, n, positions, ids };
}
function decodeBirth(data: Hex): BirthSegment {
  try {
    const { r, n, positions, ids } = inspectBirth(data);
    try {
      return decodeBirthSegment(data);
    } catch {
      // Re-read the variable-length proofs only on failure to distinguish order from truncation.
      for (let i = 0; i < n; i++) readCurveSig(r, readCurveKey(r).kind);
      if (r.remaining !== positions.length * PQ_SIG_LEN) finding("BAD_ENCODING");
      for (const i of positions) {
        if (r.uint8() !== i) finding("PQ_PROOF_ORDER");
        if (keyId(r.hex32()) !== ids[i]) finding(`KEY_ID_MISMATCH[${i}]`);
        r.bytes(PQ_SIG_LEN - 33);
      }
      finding("BAD_ENCODING");
    }
  } catch (error) {
    if (error instanceof AddressVerificationError) throw error;
    finding("BAD_ENCODING");
  }
}

function deploymentPins(input: unknown, allowNonCanonical: boolean) {
  if (input === undefined) return undefined;
  const raw = typeof input === "string" ? new JsonScanner(input).document() : input;
  const doc = record(raw, "manifest");
  if (doc.schema !== undefined || doc.nick_dag !== undefined) {
    // The full deployment loader checks the complete DAG, materialized pins and CREATE2 addresses.
    const m = loadDeploymentManifest(input, { allowNonCanonical });
    const hash = initHash(m.addresses.I);
    const sources = [doc, ...Object.values(record(doc.chains ?? {}, "manifest.chains")).map(c => record(c, "chain"))];
    for (const source of sources) {
      for (const field of ["deployer", "nick"]) agree("DEPLOYER_MISMATCH", m.deployer, optionalHex(source[field], field, 20));
      for (const field of ["initHash", "init_hash"]) agree("INIT_HASH_MISMATCH", hash, optionalHex(source[field], field, 32));
      for (const field of ["accountImpl", "implementation"]) {
        agree("IMPLEMENTATION_MISMATCH", m.addresses.I, optionalHex(source[field], field, 20));
      }
    }
    return { canonical: m.canonical, deployer: m.deployer, impl: m.addresses.I, hash, addresses: m.addresses };
  }
  record(doc, "manifest", ["canonical", "deployer", "implementation", "init_hash"]);
  if (typeof doc.canonical !== "boolean") bad("manifest canonical must be a boolean");
  if (!doc.canonical && !allowNonCanonical) throw new NonCanonicalManifestError("candidate deployment");
  const impl = optionalHex(doc.implementation, "implementation", 20);
  const hash = agree("INIT_HASH_MISMATCH", optionalHex(doc.init_hash, "init_hash", 32), impl === undefined ? undefined : initHash(impl));
  if (!hash) bad("manifest lacks an implementation or init hash");
  if (doc.canonical && (hash === CANDIDATE_INIT_HASH || hash === V050_CANDIDATE_INIT_HASH || hash === V040_CANDIDATE_INIT_HASH)) {
    throw new NonCanonicalManifestError("known test deployment labelled canonical");
  }
  return { canonical: doc.canonical, deployer: optionalHex(doc.deployer, "deployer", 20), impl, hash, addresses: undefined };
}

function verify(input: unknown, options: VerifyAddressOptions) {
  record(options, "options", ["proofs", "manifest", "allowNonCanonical", "accountImpl", "deployer", "initHash", "address", "expect"]);
  const proofs = options.proofs === undefined ? "all" : options.proofs;
  if (!["all", "pq", "none"].includes(proofs)) bad("proofs must be all, pq or none");
  if (options.allowNonCanonical !== undefined && typeof options.allowNonCanonical !== "boolean") bad("allowNonCanonical must be boolean");
  const claim = claimInput(input);
  const claimed = expectations(claim.expect);
  const independent = expectations(options.expect);
  const manifest = deploymentPins(options.manifest, options.allowNonCanonical === true);
  const roles = { entry: "Entry", cold: "R", checks: "C", p256_soft: "F", slh_verifier: "V" } as const;
  if (claim.descriptor && manifest?.addresses) {
    for (const [field, role] of Object.entries(roles)) {
      agree(`MANIFEST_ADDRESS_MISMATCH[${role}]`, optionalHex(claim.descriptor[field], field, 20), manifest.addresses[role]);
    }
  }
  const deployment = claim.deployment ?? {};
  agree("DEPLOYER_MISMATCH", NICK, optionalHex(deployment.deployer, "claim deployer", 20), optionalHex(options.deployer, "deployer", 20), manifest?.deployer);
  const pinnedImpl = optionalHex(options.accountImpl, "accountImpl", 20);
  const pinnedHash = optionalHex(options.initHash, "initHash", 32);
  const impl = agree("IMPLEMENTATION_MISMATCH", optionalHex(deployment.accountImpl, "claim accountImpl", 20), pinnedImpl, manifest?.impl);
  if (impl === ZERO_ADDRESS || impl === NICK) finding("ACCOUNT_IMPL_INVALID");
  const hash = agree("INIT_HASH_MISMATCH", optionalHex(deployment.initHash, "claim initHash", 32), pinnedHash, manifest?.hash, impl === undefined ? undefined : initHash(impl));
  if (!hash) bad("a clone init hash or implementation is required");
  const expectedAddress = agree("ACCOUNT_MISMATCH", claim.address, optionalHex(options.address, "address", 20));
  const segment = decodeBirth(claim.segment);
  const opening = segment.opening;
  const c = birthCommitment(segment);
  const address = create2Address(c, hash);
  const root = pqRoot(opening.pqEpoch, opening.keyIds);
  const x = commitX(root, opening.salt);
  const curveKeys = segment.curveProofs.map(proof => proof.key);
  const seen = new Set<Hex>();
  for (const [i, proof] of segment.curveProofs.entries()) {
    const { kind, key } = proof.key;
    const subject = slotHash(kind, key);
    if (subject !== opening.slotHashes[i]) finding(`SLOT_HASH_MISMATCH[${i}]`);
    if (seen.has(key)) finding("DUPLICATE_KEY");
    seen.add(key);
    if (kind === 1 || kind === 2) {
      try { p256.ProjectivePoint.fromHex("04" + key.slice(2)); }
      catch { finding(`INVALID_KEY[${i}]`); }
    } else if (key === ZERO_ADDRESS) finding(`INVALID_KEY[${i}]`);
    if (proofs === "all") {
      const structHash = birthStructHash(c, i, subject);
      const digest = kind === KIND_SECP256K1_EIP712 ? structHash : wrap(address, structHash);
      if (!verifyCurveSig(address, proof.key, digest, proof.sig)) finding(`BIRTH_PROOF_INVALID[${i}]`);
    }
  }
  for (const proof of segment.pqProofs) {
    const i = proof.index;
    const id = keyId(proof.pk);
    if (opening.keyIds[i] !== id) finding(`KEY_ID_MISMATCH[${i}]`);
    if (proofs !== "none" && !verifyPqSig(birthpqDigest(address, c, i, id), id, proof)) finding(`BIRTHPQ_PROOF_INVALID[${i}]`);
  }
  agree("ACCOUNT_MISMATCH", address, expectedAddress);
  agree("COMMITMENT_MISMATCH", c, claim.commitment);
  const native = "initialModule" in opening ? opening : undefined;
  const module = native?.initialModule ?? ZERO_ADDRESS;
  const moduleHash = native?.initialModuleCodeHash ?? ZERO_WORD;
  const policy = native?.initPolicyHash ?? ZERO_WORD;
  for (const expect of [claimed, independent]) {
    for (const k of expect.curveKeys) {
      if (!curveKeys.some(key => key.kind === k.kind && key.key === k.key)) finding("EXPECTED_CURVE_KEY_ABSENT");
    }
    for (const pk of expect.pqPublicKeys) {
      if (!segment.pqProofs.some(proof => proof.pk === pk)) finding("EXPECTED_PQ_KEY_ABSENT");
    }
    agree("INITIALMODULE_MISMATCH", expect.initialModule, module);
    agree("INITIALMODULECODEHASH_MISMATCH", expect.initialModuleCodeHash, moduleHash);
    agree("INITPOLICYHASH_MISMATCH", expect.initPolicyHash, policy);
  }
  const m = segment.pqProofs.length;
  const unverified: string[] = [];
  if (proofs !== "all") unverified.push("classical birth signatures");
  if (proofs === "none") unverified.push("PQ birth signatures");
  if (!manifest?.canonical && !pinnedImpl && !pinnedHash) unverified.push("independent deployment pin");
  const keysBound = curveKeys.every(k => independent.curveKeys.some(e => e.kind === k.kind && e.key === k.key))
    && segment.pqProofs.every(p => independent.pqPublicKeys.includes(p.pk));
  if (!keysBound) unverified.push("independent key expectations");
  if (module !== ZERO_ADDRESS && (independent.initialModule === undefined ||
      independent.initialModuleCodeHash === undefined || independent.initPolicyHash === undefined)) {
    unverified.push("independent module expectations");
  }
  return {
    status: unverified.length === 0 ? "VERIFIED" as const : "PARTIAL_VERIFIED" as const,
    scope: "birth" as const, proofs, n: opening.n, m, address, pqRoot: root, X: x, commitment: c,
    slotHashes: opening.slotHashes, curveKeys, keyIds: opening.keyIds,
    pqPublicKeys: opening.keyIds.map((_id, index) => segment.pqProofs.find(p => p.index === index)?.pk ?? null),
    initialModule: module, initialModuleCodeHash: moduleHash, initPolicyHash: policy,
    proofs_checked: (proofs === "all" ? opening.n : 0) + (proofs === "none" ? 0 : m),
    segment_bytes_length: (claim.segment.length - 2) / 2, deployer: NICK, init_hash: hash, unverified,
    limitations: ["network contract code", "manifest authenticity", "key custody", "post-birth history"],
  };
}

export type AddressCertificate = ReturnType<typeof verify>;
/** Verify a claim, descriptor, or raw birth bytes against independently supplied deployment parameters. */
export function verifyAddressClaim(input: unknown, options: VerifyAddressOptions = {}): AddressCertificate {
  try {
    return verify(input, options);
  } catch (error) {
    if (error instanceof AddressVerificationError) throw error;
    if (error instanceof NonCanonicalManifestError) throw new AddressVerificationError("NONCANONICAL_MANIFEST", 2);
    bad(error instanceof Error ? error.message : "invalid input");
  }
}
