// SPDX-License-Identifier: MIT

/**
 * Deployment manifests: the addresses and code hashes of one deployment of the contracts.
 *
 * A manifest is a JSON document of schema `create2-dag-manifest/1`. Its `canonical` member says whether it describes
 * the canonical deployment or a test deployment. `loadDeploymentManifest` refuses every manifest that is not
 * canonical unless the caller opts in, and the two cases have distinct static types, so a test deployment cannot be
 * passed where the canonical one is required.
 *
 * The loader checks internal CREATE2, pin and init-hash consistency and refuses to relabel the embedded test
 * candidate as canonical. Obtain canonical manifests from a trusted distribution. The consistency checks are:
 *
 *     node.address    = create2Address(node.salt, node.initcode_keccak, deployer)
 *     addresses[role] = node.address
 *     pin.value       = node.runtime_codehash           for the four pinned contracts
 *     chain.init_hash = initHash(addresses.I)           the creation hash of every account clone
 *     step.calldata   = node.salt || creation code      with keccak256(creation code) = node.initcode_keccak
 *
 * Addresses are accepted in lowercase or with a valid EIP-55 checksum and are returned in lowercase. Omitted
 * or empty chain records are returned as `chains: {}`.
 */

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address,
  type Hex32,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  assertHex,
  bytesToHex,
  hexToBytes,
  utf8ToBytes,
} from "./bytes.js";
import { create2Address, initHash } from "./commitment.js";
import { NICK } from "./constants.js";
import { CodecError, NonCanonicalManifestError } from "./errors.js";

/** The only manifest schema this module reads. */
export const DEPLOYMENT_MANIFEST_SCHEMA = "create2-dag-manifest/1";

/**
 * Key of a contract in `addresses`: the P-256 verifier `F`, the SLH-DSA verifier `V`, the checks contract `C`, the
 * cold contract `R`, the account implementation `I` and the entry contract `Entry`.
 */
export type DeploymentRole = "F" | "V" | "C" | "R" | "I" | "Entry";

/** Role of a node of the deployment graph. The entry contract is `E` here and `Entry` in `addresses`. */
export type NickDagRole = "F" | "V" | "C" | "R" | "I" | "E";

/** Name of a runtime code hash that a contract compares in its constructor. */
export type DeploymentPinName = "CHECKS_HASH" | "COLD_HASH" | "P256_SOFT_HASH" | "SLH_VERIFIER_HASH";

/** One contract of the deployment graph, created with CREATE2 by the deterministic deployment proxy. */
export interface NickDagNode {
  readonly role: NickDagRole;
  /** Name of the contract. */
  readonly contract: string;
  readonly address: Address;
  /** Constructor arguments: the addresses of earlier nodes. */
  readonly args: readonly Address[];
  /** CREATE2 salt. */
  readonly salt: Hex32;
  /** keccak256 of the creation code followed by the encoded constructor arguments. */
  readonly initcode_keccak: Hex32;
  /** keccak256 of the deployed runtime code. */
  readonly runtime_codehash: Hex32;
}

/** The deployment graph: six nodes in creation order. */
export interface NickDag {
  readonly deployer: Address;
  /**
   * Human-readable rule that derives each salt, when the manifest states one. It is informative: the loader checks
   * addresses, not this text.
   */
  readonly salt_scheme?: string;
  readonly nodes: readonly NickDagNode[];
}

/** A pinned runtime code hash and the contracts whose code embeds it. */
export interface DeploymentPin {
  readonly value: Hex32;
  readonly embedded_in: Readonly<Record<string, boolean>>;
}

/** The record of the deployment on one network. */
export interface ChainDeployment {
  readonly chain_id: number;
  /** Date of the deployment, `YYYY-MM-DD`. */
  readonly date: string;
  /** Creation hash of every account clone on this network: `initHash(addresses.I)`. */
  readonly init_hash: Hex32;
  /** The deterministic deployment proxy on this network. */
  readonly nick: Address;
}

interface DeploymentManifestBody {
  readonly schema: typeof DEPLOYMENT_MANIFEST_SCHEMA;
  readonly deployable: true;
  /** The deterministic deployment proxy that creates every node and every account. */
  readonly deployer: Address;
  readonly addresses: Readonly<Record<DeploymentRole, Address>>;
  readonly nick_dag: NickDag;
  readonly pins: Readonly<Record<DeploymentPinName, DeploymentPin>>;
  /** Networks on which the graph is deployed, by name. Empty when the manifest records none. */
  readonly chains: Readonly<Record<string, ChainDeployment>>;
}

/** A manifest of the canonical deployment. */
export interface CanonicalDeploymentManifest extends DeploymentManifestBody {
  readonly canonical: true;
}

/** A manifest of a test deployment. Its addresses are not the canonical ones and must not be presented as such. */
export interface NonCanonicalDeploymentManifest extends DeploymentManifestBody {
  readonly canonical: false;
}

/** A validated deployment manifest. Check `canonical` before treating its addresses as the canonical ones. */
export type DeploymentManifest = CanonicalDeploymentManifest | NonCanonicalDeploymentManifest;

/** Options of `loadDeploymentManifest`. */
export interface LoadDeploymentManifestOptions {
  /** Accept a manifest whose `canonical` member is `false`. Without it such a manifest is refused. */
  readonly allowNonCanonical?: boolean;
}

interface DagStep {
  readonly role: DeploymentRole;
  readonly node: NickDagRole;
  readonly contract: string;
  readonly args: readonly DeploymentRole[];
  readonly pin?: DeploymentPinName;
}

/** The deployment graph in creation order: each node takes the addresses of earlier nodes as arguments. */
const DAG: readonly DagStep[] = [
  { role: "F", node: "F", contract: "P256Verifier", args: [], pin: "P256_SOFT_HASH" },
  { role: "V", node: "V", contract: "GlauxSlhVerifier", args: [], pin: "SLH_VERIFIER_HASH" },
  { role: "C", node: "C", contract: "GlauxChecks", args: ["F", "V"], pin: "CHECKS_HASH" },
  { role: "R", node: "R", contract: "GlauxCold", args: ["F", "C"], pin: "COLD_HASH" },
  { role: "I", node: "I", contract: "GlauxAccount", args: ["F", "R", "C"] },
  { role: "Entry", node: "E", contract: "GlauxEntry", args: ["I"] },
];

const PIN_NAMES: readonly DeploymentPinName[] = ["CHECKS_HASH", "COLD_HASH", "P256_SOFT_HASH", "SLH_VERIFIER_HASH"];
const MODE_CANONICAL = "canonical";
const MODE_PRE_CANONICAL = "pre-canonical";

const ADDRESS_PATTERN = /^0x[0-9a-fA-F]{40}$/;
const CHAIN_NAME_PATTERN = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const CONTRACT_NAME_PATTERN = /^[A-Za-z][A-Za-z0-9]*$/;
const DATE_PATTERN = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;

type JsonObject = Readonly<Record<string, unknown>>;

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    for (const item of Object.values(value)) {
      deepFreeze(item);
    }
    Object.freeze(value);
  }
  return value;
}

function readObject(value: unknown, name: string): JsonObject {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new CodecError(`${name} must be an object`);
  }
  return value as JsonObject;
}

function readList(value: unknown, name: string, length: number): readonly unknown[] {
  if (!Array.isArray(value)) {
    throw new CodecError(`${name} must be an array`);
  }
  if (value.length !== length) {
    throw new CodecError(`${name} must have ${length} entries, got ${value.length}`);
  }
  return value;
}

function readText(value: unknown, name: string): string {
  if (typeof value !== "string") {
    throw new CodecError(`${name} must be a string`);
  }
  return value;
}

/** An own member of a JSON object, `undefined` when absent. Inherited members are never read. */
function member(source: JsonObject, key: string): unknown {
  return Object.hasOwn(source, key) ? source[key] : undefined;
}

function readHash(value: unknown, name: string): Hex32 {
  return assertHex(value, name, WORD_LENGTH);
}

function readAddress(value: unknown, name: string): Address {
  if (typeof value !== "string" || !ADDRESS_PATTERN.test(value)) {
    throw new CodecError(`${name} must be a 20-byte hex address`);
  }
  const lower = value.toLowerCase() as Address;
  if (value !== lower && value !== checksumAddress(lower)) {
    throw new CodecError(`${name} has an invalid EIP-55 checksum`);
  }
  return lower;
}

function requireEqual(actual: string, expected: string | undefined, name: string, meaning: string): void {
  if (actual !== expected) {
    throw new CodecError(`${name} is not ${meaning}`);
  }
}

/**
 * The EIP-55 mixed-case form of an address, for display and for comparison with a checksummed source.
 *
 * The SDK itself carries addresses in lowercase: the result is text for a reader, not an `Address`.
 */
export function checksumAddress(address: Address): string {
  const digits = assertHex(address, "address", ADDRESS_LENGTH).slice(2);
  const hash = keccak_256(utf8ToBytes(digits));
  let out = "0x";
  for (let index = 0; index < digits.length; index++) {
    const nibble = ((hash[index >> 1] as number) >> (index % 2 === 0 ? 4 : 0)) & 0x0f;
    const digit = digits.charAt(index);
    out += nibble >= 8 ? digit.toUpperCase() : digit;
  }
  return out;
}

function readNodes(dag: JsonObject, deployer: Address): NickDagNode[] {
  const rawNodes = readList(member(dag, "nodes"), "manifest.nick_dag.nodes", DAG.length);
  const byRole = new Map<DeploymentRole, Address>();
  return DAG.map((step, index) => {
    const where = `manifest.nick_dag.nodes[${index}]`;
    const raw = readObject(rawNodes[index], where);
    requireEqual(readText(member(raw, "role"), `${where}.role`), step.node, `${where}.role`, `"${step.node}"`);
    requireEqual(
      readText(member(raw, "contract"), `${where}.contract`),
      step.contract,
      `${where}.contract`,
      `"${step.contract}"`,
    );
    const salt = readHash(member(raw, "salt"), `${where}.salt`);
    const initcodeKeccak = readHash(member(raw, "initcode_keccak"), `${where}.initcode_keccak`);
    const runtimeCodehash = readHash(member(raw, "runtime_codehash"), `${where}.runtime_codehash`);
    const address = readAddress(member(raw, "address"), `${where}.address`);
    requireEqual(
      address,
      create2Address(salt, initcodeKeccak, deployer),
      `${where}.address`,
      "the CREATE2 address of its salt and creation code hash",
    );
    const expectedArgs = step.args.map((role) => byRole.get(role) as Address);
    const args = readList(member(raw, "args"), `${where}.args`, expectedArgs.length);
    expectedArgs.forEach((expected, position) => {
      const name = `${where}.args[${position}]`;
      requireEqual(readAddress(args[position], name), expected, name, `the address of ${step.args[position]}`);
    });
    byRole.set(step.role, address);
    return {
      role: step.node,
      contract: step.contract,
      address,
      args: expectedArgs,
      salt,
      initcode_keccak: initcodeKeccak,
      runtime_codehash: runtimeCodehash,
    };
  });
}

function readAddresses(source: JsonObject, nodes: readonly NickDagNode[]): Record<DeploymentRole, Address> {
  const raw = readObject(member(source, "addresses"), "manifest.addresses");
  const roles = DAG.map((step) => step.role as string);
  for (const key of Object.keys(raw)) {
    if (!roles.includes(key)) {
      throw new CodecError(`manifest.addresses.${key} is not a role of the deployment`);
    }
  }
  const out = {} as Record<DeploymentRole, Address>;
  DAG.forEach((step, index) => {
    const name = `manifest.addresses.${step.role}`;
    const address = readAddress(member(raw, step.role), name);
    requireEqual(address, nodes[index]?.address, name, "the address of its node");
    out[step.role] = address;
  });
  return out;
}

function readPins(source: JsonObject, nodes: readonly NickDagNode[]): Record<DeploymentPinName, DeploymentPin> {
  const raw = readObject(member(source, "pins"), "manifest.pins");
  for (const key of Object.keys(raw)) {
    if (!(PIN_NAMES as readonly string[]).includes(key)) {
      throw new CodecError(`manifest.pins.${key} is not a pin of the deployment`);
    }
  }
  const out = {} as Record<DeploymentPinName, DeploymentPin>;
  DAG.forEach((step, index) => {
    if (step.pin === undefined) {
      return;
    }
    const where = `manifest.pins.${step.pin}`;
    const pin = readObject(member(raw, step.pin), where);
    const value = readHash(member(pin, "value"), `${where}.value`);
    requireEqual(value, nodes[index]?.runtime_codehash, `${where}.value`, `the runtime code hash of ${step.contract}`);
    const rawEmbedded = readObject(member(pin, "embedded_in"), `${where}.embedded_in`);
    const embedded: Record<string, boolean> = {};
    for (const [contract, flag] of Object.entries(rawEmbedded)) {
      if (!CONTRACT_NAME_PATTERN.test(contract) || typeof flag !== "boolean") {
        throw new CodecError(`${where}.embedded_in must map contract names to booleans`);
      }
      embedded[contract] = flag;
    }
    out[step.pin] = { value, embedded_in: embedded };
  });
  return out;
}

/**
 * The creation transactions, when the manifest carries them: each one must be sent to the deployer and create the
 * node it names.
 */
function checkSteps(source: JsonObject, nodes: readonly NickDagNode[], deployer: Address): void {
  const rawSteps = member(source, "steps");
  if (rawSteps === undefined) {
    return;
  }
  const steps = readList(rawSteps, "manifest.steps", nodes.length);
  nodes.forEach((node, index) => {
    const where = `manifest.steps[${index}]`;
    const step = readObject(steps[index], where);
    requireEqual(
      readAddress(member(step, "to"), `${where}.to`),
      deployer,
      `${where}.to`,
      "the deployer of the manifest",
    );
    requireEqual(
      readText(member(step, "role"), `${where}.role`),
      DAG[index]?.role,
      `${where}.role`,
      "the role of its node",
    );
    requireEqual(
      readText(member(step, "contract"), `${where}.contract`),
      node.contract,
      `${where}.contract`,
      "the contract of its node",
    );
    requireEqual(
      readAddress(member(step, "address"), `${where}.address`),
      node.address,
      `${where}.address`,
      "the address of its node",
    );
    requireEqual(readHash(member(step, "salt"), `${where}.salt`), node.salt, `${where}.salt`, "the salt of its node");
    requireEqual(
      readHash(member(step, "initcode_keccak"), `${where}.initcode_keccak`),
      node.initcode_keccak,
      `${where}.initcode_keccak`,
      "the creation code hash of its node",
    );
    requireEqual(
      readHash(member(step, "runtime_codehash"), `${where}.runtime_codehash`),
      node.runtime_codehash,
      `${where}.runtime_codehash`,
      "the runtime code hash of its node",
    );
    const rawCalldata = member(step, "calldata");
    if (rawCalldata !== undefined) {
      const name = `${where}.calldata`;
      const calldata = hexToBytes(readText(rawCalldata, name).toLowerCase(), name);
      if (calldata.length <= WORD_LENGTH) {
        throw new CodecError(`${name} must be a salt followed by creation code`);
      }
      requireEqual(bytesToHex(calldata.subarray(0, WORD_LENGTH)), node.salt, name, "prefixed by the salt of its node");
      requireEqual(
        bytesToHex(keccak_256(calldata.subarray(WORD_LENGTH))),
        node.initcode_keccak,
        name,
        "the creation code of its node",
      );
    }
  });
}

function readChains(
  source: JsonObject,
  nodes: readonly NickDagNode[],
  deployer: Address,
  init: Hex32,
): Record<string, ChainDeployment> {
  const out: Record<string, ChainDeployment> = {};
  const rawChains = member(source, "chains");
  if (rawChains === undefined) {
    return out;
  }
  const seen = new Set<number>();
  for (const [chainName, rawChain] of Object.entries(readObject(rawChains, "manifest.chains"))) {
    if (!CHAIN_NAME_PATTERN.test(chainName)) {
      throw new CodecError("manifest.chains has a malformed network name");
    }
    const where = `manifest.chains.${chainName}`;
    const chain = readObject(rawChain, where);
    const chainId = member(chain, "chain_id");
    if (typeof chainId !== "number" || !Number.isSafeInteger(chainId) || chainId <= 0) {
      throw new CodecError(`${where}.chain_id must be a positive integer`);
    }
    if (seen.has(chainId)) {
      throw new CodecError(`${where}.chain_id repeats the chain id of another network`);
    }
    seen.add(chainId);
    const date = readText(member(chain, "date"), `${where}.date`);
    if (!DATE_PATTERN.test(date)) {
      throw new CodecError(`${where}.date must be YYYY-MM-DD`);
    }
    const initHashValue = readHash(member(chain, "init_hash"), `${where}.init_hash`);
    requireEqual(initHashValue, init, `${where}.init_hash`, "the clone creation hash of the account implementation");
    const nick = readAddress(member(chain, "nick"), `${where}.nick`);
    requireEqual(nick, deployer, `${where}.nick`, "the deployer of the manifest");
    const rawSteps = member(chain, "steps");
    if (rawSteps !== undefined) {
      const steps = readList(rawSteps, `${where}.steps`, nodes.length);
      nodes.forEach((node, index) => {
        const at = `${where}.steps[${index}]`;
        const step = readObject(steps[index], at);
        const role = readText(member(step, "role"), `${at}.role`);
        requireEqual(role, DAG[index]?.role, `${at}.role`, "the role of its node");
        const address = readAddress(member(step, "address"), `${at}.address`);
        requireEqual(address, node.address, `${at}.address`, "the address of its node");
        requireEqual(
          readHash(member(step, "runtime_codehash"), `${at}.runtime_codehash`),
          node.runtime_codehash,
          `${at}.runtime_codehash`,
          "the runtime code hash of its node",
        );
      });
    }
    out[chainName] = { chain_id: chainId, date, init_hash: initHashValue, nick };
  }
  return out;
}

/**
 * The build section, when the manifest carries one. It states the mode it was produced in, which must agree with
 * the `canonical` member. Its `addresses` map roles to addresses and its `pins` map pin names to bare code hashes:
 * when present, each must repeat the manifest. `addresses` names the four pinned contracts and may name the others.
 */
function checkMode(
  source: JsonObject,
  canonical: boolean,
  addresses: Readonly<Record<DeploymentRole, Address>>,
  pins: Readonly<Record<DeploymentPinName, DeploymentPin>>,
): void {
  const rawSection = member(source, "checks_hash");
  if (rawSection === undefined) {
    return;
  }
  const section = readObject(rawSection, "manifest.checks_hash");
  const mode = member(section, "mode");
  if (mode !== MODE_CANONICAL && mode !== MODE_PRE_CANONICAL) {
    throw new CodecError(`manifest.checks_hash.mode must be "${MODE_CANONICAL}" or "${MODE_PRE_CANONICAL}"`);
  }
  if ((mode === MODE_CANONICAL) !== canonical) {
    throw new CodecError("manifest.canonical disagrees with manifest.checks_hash.mode");
  }

  const rawAddresses = member(section, "addresses");
  if (rawAddresses !== undefined) {
    const where = "manifest.checks_hash.addresses";
    const sectionAddresses = readObject(rawAddresses, where);
    for (const key of Object.keys(sectionAddresses)) {
      if (!DAG.some((step) => step.role === key)) {
        throw new CodecError(`${where}.${key} is not a role of the deployment`);
      }
    }
    for (const step of DAG) {
      const rawAddress = member(sectionAddresses, step.role);
      if (rawAddress === undefined && step.pin === undefined) {
        continue;
      }
      const name = `${where}.${step.role}`;
      requireEqual(readAddress(rawAddress, name), addresses[step.role], name, "the address of its role");
    }
  }

  const rawPins = member(section, "pins");
  if (rawPins !== undefined) {
    const where = "manifest.checks_hash.pins";
    const sectionPins = readObject(rawPins, where);
    for (const key of Object.keys(sectionPins)) {
      if (!(PIN_NAMES as readonly string[]).includes(key)) {
        throw new CodecError(`${where}.${key} is not a pin of the deployment`);
      }
    }
    for (const pinName of PIN_NAMES) {
      const name = `${where}.${pinName}`;
      requireEqual(readHash(member(sectionPins, pinName), name), pins[pinName].value, name, "the value of its pin");
    }
  }
}

/**
 * Validate a deployment manifest and return its typed, frozen form.
 *
 * `raw` is the JSON text of a manifest or the value parsed from it. A manifest whose `canonical` member is not
 * `true` is refused with `NonCanonicalManifestError` unless `{ allowNonCanonical: true }` is passed. The loader
 * checks internal CREATE2, pin and init-hash consistency and refuses malformed data or the embedded test candidate
 * relabeled as canonical with `CodecError`. Obtain canonical manifests from a trusted distribution.
 */
export function loadDeploymentManifest(
  raw: unknown,
  options?: { readonly allowNonCanonical?: false },
): CanonicalDeploymentManifest;
export function loadDeploymentManifest(raw: unknown, options: LoadDeploymentManifestOptions): DeploymentManifest;
export function loadDeploymentManifest(raw: unknown, options?: LoadDeploymentManifestOptions): DeploymentManifest {
  let parsed = raw;
  if (typeof raw === "string") {
    try {
      parsed = JSON.parse(raw) as unknown;
    } catch (cause) {
      throw new CodecError("manifest is not valid JSON", { cause });
    }
  }
  const source = readObject(parsed, "manifest");
  const canonical = member(source, "canonical");
  if (canonical !== true && options?.allowNonCanonical !== true) {
    throw new NonCanonicalManifestError(
      "the deployment manifest is not canonical: pass { allowNonCanonical: true } to use a test deployment",
    );
  }
  if (typeof canonical !== "boolean") {
    throw new CodecError("manifest.canonical must be a boolean");
  }
  if (member(source, "schema") !== DEPLOYMENT_MANIFEST_SCHEMA) {
    throw new CodecError(`manifest.schema must be "${DEPLOYMENT_MANIFEST_SCHEMA}"`);
  }
  if (member(source, "deployable") !== true) {
    throw new CodecError("manifest.deployable must be true");
  }
  const deployer = readAddress(member(source, "deployer"), "manifest.deployer");
  requireEqual(deployer, NICK, "manifest.deployer", "the deterministic deployment proxy");

  const dag = readObject(member(source, "nick_dag"), "manifest.nick_dag");
  const dagDeployer = readAddress(member(dag, "deployer"), "manifest.nick_dag.deployer");
  requireEqual(dagDeployer, deployer, "manifest.nick_dag.deployer", "the deployer of the manifest");
  const rawSaltScheme = member(dag, "salt_scheme");
  const saltScheme =
    rawSaltScheme === undefined ? undefined : readText(rawSaltScheme, "manifest.nick_dag.salt_scheme");
  const nodes = readNodes(dag, deployer);

  const addresses = readAddresses(source, nodes);
  const pins = readPins(source, nodes);
  const implementation = nodes.find((node) => node.role === "I");
  if (canonical && [
    addresses.I, addresses.Entry, pins.CHECKS_HASH.value, pins.COLD_HASH.value, implementation?.runtime_codehash,
  ].some((value) => value !== undefined && TEST_CANDIDATE_IDENTIFIERS.has(value))) {
    throw new CodecError("known non-canonical test deployment cannot be loaded as canonical");
  }
  checkMode(source, canonical, addresses, pins);
  checkSteps(source, nodes, deployer);
  const chains = readChains(source, nodes, deployer, initHash(addresses.I));

  const body: DeploymentManifestBody = {
    schema: DEPLOYMENT_MANIFEST_SCHEMA,
    deployable: true,
    deployer,
    addresses,
    nick_dag:
      saltScheme === undefined
        ? { deployer: dagDeployer, nodes }
        : { deployer: dagDeployer, salt_scheme: saltScheme, nodes },
    pins,
    chains,
  };
  return deepFreeze(canonical ? { ...body, canonical: true as const } : { ...body, canonical: false as const });
}

/** The creation hash of every account clone of a deployment: `initHash(addresses.I)`. */
export function deploymentInitHash(manifest: DeploymentManifest): Hex32 {
  return initHash(manifest.addresses.I);
}

// ---------------------------------------------------------------------------------------------------------------
// The test deployment recorded in `deploy/glaux-k1-testnet-candidate.json`.
// ---------------------------------------------------------------------------------------------------------------

/** Clone creation hashes of the testnet candidate families. */
export const CANDIDATE_INIT_HASH: Hex32 = "0xbd6395082d01ccc117201e039861fec195ca8abc740682d61df84285839a6ce6";
export const V050_CANDIDATE_INIT_HASH: Hex32 = "0xe7aa4c93f7865c4eabfa5d1c7c58b2daea3024f58bb060142f3e83c6b274bd7a";
export const V040_CANDIDATE_INIT_HASH: Hex32 = "0xe69d9c52a1a0b2399091e19a04441cd563c78e1dba278dd28cebdb5b5e428952";

const salts = {
  F: "0x83d22f6b5c5e9c371e2ca7c73bccdb546d8efd2a387853838f2675af6a98f045",
  V: "0x1aa2b000491f5f1013239542b3ca591eccc590984e1d545669a326a54828e3b3",
  C: "0x295d6e24f1790d815f06c198b8a1a2851ba66b0ccf9c390e5244fd4b730c1186",
  R: "0xe31bfa7a173b8318e6c1bbfd21575c530509ca82cb19f5cecef364ac3c706655",
  I: "0x002cb8d0084e0d49330ce00246cd1a4436188f30d1bad61877c317ef788bf201",
  Entry: "0x7f11ddee9fc75786582c07bb58ed27dc6b005e362fb9f8433e9fc52c8503f66e",
} as const;

type CandidateNodes = Record<DeploymentRole, Pick<NickDagNode, "address" | "initcode_keccak" | "runtime_codehash">>;

const candidateNodes: CandidateNodes = {
  F: {
    address: "0xa8aa7d6525ab427d1a4a51ce2a4b2ad7d97d6ef3",
    initcode_keccak: "0xefb84c361c4fae246070238bddd318903e0f473a390f5a70f672ec16631e5a9c",
    runtime_codehash: "0x861fcab33b8882c3e9d109fdeaf29d2c8b62a06079561b1c0b106c1ce04575f4",
  },
  V: {
    address: "0x8e54ce06a80620061bf0c54251f5f888b800caf9",
    initcode_keccak: "0x5dd33a37df505e72331e54c5802107c09b5c865840d23e89fcf3ec75cd8b228c",
    runtime_codehash: "0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039",
  },
  C: {
    address: "0xd09dfd9daef8a1c6b89b54c759351913917d3a2d",
    initcode_keccak: "0x91ddf32f3f464e1e196d61c6e762f90722e65748327877f9a6942d52db1b45a9",
    runtime_codehash: "0xb08ebf8c79fb1ce79dd4013face5b96bc148674ab6a6b3a09df7d916bb5ec351",
  },
  R: {
    address: "0x3b7a0ba150d21f5081ad382e325d26a9536882da",
    initcode_keccak: "0xff4dae1eb45685c3ad91a17cf7adda15cb766d0597c14ac742d468620e1dfdc8",
    runtime_codehash: "0x52d43c7c23cb019b86bef9188ba50fcb8cdc098f630e9a5214e6647b273a4cba",
  },
  I: {
    address: "0x91cc8b13a3860f6b35ddb2e6860825e833b0dc06",
    initcode_keccak: "0x9df921c0e38113402e3b4ddab15ba3aa39de892fe13f8c603e5d8e3bc82e9467",
    runtime_codehash: "0x7364195c6178a99525a138d906bbf7b0b4d26da643dd40de376b0a082d5193ad",
  },
  Entry: {
    address: "0x1338667649bbfb818ee6d9f938cf34c3f722b79f",
    initcode_keccak: "0x2e32595a298149dddcf64cae6cee197283bad96a17be83d4ce3394c46a0537e0",
    runtime_codehash: "0x21be2ac762724605878b58a633263d6a82656e4e6b310c70b08dd41fc37233a7",
  },
};

const v050Nodes: CandidateNodes = {
  F: candidateNodes.F,
  V: candidateNodes.V,
  C: {
    address: "0x7eeb55a568a267465a1744b24c2b7c78c388be7c",
    initcode_keccak: "0x05471baaface1c21df4cc603adc33376974d0bdc927e8142b6c8bac5e49fb521",
    runtime_codehash: "0x67fcb4dcdadac063835a74bc844ccae382dcc45c937a212eb34b4e02d6f2cce2",
  },
  R: {
    address: "0xf787c1aa21a75352b7f72dba97bdbd3811db4a80",
    initcode_keccak: "0xb0db0764fa39163c6b72a3581c95b439290589c50574350a4e4f10d369bafc7a",
    runtime_codehash: "0x091784fbcb8b821c9caef395cc47eee0a963516eee4cba6379a9ed6b4aaa1f00",
  },
  I: {
    address: "0x00f477c6169b84121a27a1e79c17ba127f370576",
    initcode_keccak: "0xb462c182214cb25610970de2949a3c4ac1f7d39abc714264f3be50189a6bb53e",
    runtime_codehash: "0x918778de6ab82edf837a4e235732dafafc28bccc9f47358ac8458014ceee1bef",
  },
  Entry: {
    address: "0xf383e8d0c2ecef63454f75f27b69086c3fc8de0b",
    initcode_keccak: "0x70866745110dfdafc5d1f3a808964da69684566c9e9c95d0344e74ea0fa5e471",
    runtime_codehash: "0xebd022f8ad2263edca56a9c938242481a5c691fc527779ab3c4ac557a78f0cb6",
  },
};

const legacyNodes: CandidateNodes = {
  F: candidateNodes.F,
  V: candidateNodes.V,
  C: {
    address: "0xe57c6ad3eaac7bf64b8d423ae6b80accd467d8c4",
    initcode_keccak: "0x520efcc1d9693ed97cce36f3aee1bbff4225fd38b188619abd27c9d566e62858",
    runtime_codehash: "0x429d0a301bce2e1fb56a79a0f4e7f4f43694ba066136867cae52eaba40bf806b",
  },
  R: {
    address: "0xa334c6ca01c9747e2c831fc7eb2feeb47df23997",
    initcode_keccak: "0xfba5a8895fa6c2c8dc13a3ac82d453b1c673c9343a5e1f46c716279085b06a91",
    runtime_codehash: "0xe0ebef9d923004d78916b34db712c86f331fd6ba08d011dd73beb104024ba36d",
  },
  I: {
    address: "0x196fea1ab1653a28e51f38ce4cc0d2eabc3b9689",
    initcode_keccak: "0x2246e53b46a531577df5a861c62a97a67d731bc4886f6793f934bdb0481d9835",
    runtime_codehash: "0x534d293fc04b256a692faf920e6fb879c579bb7722c71e0a130f573a9178e0f0",
  },
  Entry: {
    address: "0x54ff4e4c6ab4556a9dc7525948299c2e2bad40f6",
    initcode_keccak: "0xb5631db4abc8c5c1eff55cbe2e9368ef32d4d0a93775e529099fb3353ac589f2",
    runtime_codehash: "0x85dcf4343ea3fdf4f9be53ac79e0daba4475cd4ea722da25423a7b7a2dd3ea79",
  },
};

function candidateManifest(nodes: CandidateNodes, chains: NonCanonicalDeploymentManifest["chains"]): NonCanonicalDeploymentManifest {
  const addresses = {} as Record<DeploymentRole, Address>;
  for (const { role } of DAG) addresses[role] = nodes[role].address;
  return deepFreeze({
    schema: DEPLOYMENT_MANIFEST_SCHEMA,
    canonical: false,
    deployable: true,
    deployer: NICK,
    addresses,
    nick_dag: { deployer: NICK, nodes: DAG.map(({ role, node, contract, args }) => ({
      role: node, contract, args: args.map((arg) => addresses[arg]), salt: salts[role], ...nodes[role],
    })) },
    pins: {
      CHECKS_HASH: { value: nodes.C.runtime_codehash, embedded_in: { GlauxAccount: true, GlauxCold: true } },
      COLD_HASH: { value: nodes.R.runtime_codehash, embedded_in: { GlauxAccount: true } },
      P256_SOFT_HASH: { value: nodes.F.runtime_codehash, embedded_in: { GlauxAccount: true, GlauxChecks: true, GlauxCold: true } },
      SLH_VERIFIER_HASH: { value: nodes.V.runtime_codehash, embedded_in: { GlauxChecks: true } },
    },
    chains,
  });
}

/** Clone creation hash of the superseded v0.6.0 pre-remediation candidate (`a31ce15`). */
export const V060_DRAFT_CANDIDATE_INIT_HASH: Hex32 = "0x1d5c6df05a9a8e4d1cc106e752f92a7f1b0a1289804033a861ee312b9c440da3";
/** Clone creation hash of the pre-v0.4.0 Sepolia candidate (2026-12-08). */
export const PRE_V040_CANDIDATE_INIT_HASH: Hex32 = "0x8447dabf3bee9808548b9786b3c393767b54c849979d11fe8a23300f36d0efe9";

/**
 * Clone creation hashes of every test deployment ever published. A manifest that declares `canonical: true` and
 * carries one of them is always refused. A superseded candidate stays on this list when a newer one replaces
 * `CANDIDATE_INIT_HASH`.
 */
export const KNOWN_TEST_INIT_HASHES: ReadonlySet<Hex32> = new Set<Hex32>([
  CANDIDATE_INIT_HASH,
  V060_DRAFT_CANDIDATE_INIT_HASH,
  V050_CANDIDATE_INIT_HASH,
  V040_CANDIDATE_INIT_HASH,
  PRE_V040_CANDIDATE_INIT_HASH,
]);

/**
 * Identifiers of superseded candidates that are not (or no longer) described by a full node table: the v0.6.0
 * pre-remediation draft (`I`, `Entry`, runtime hash of `I`) and the pre-v0.4.0 Sepolia candidate (`I`, `Entry`).
 */
const SUPERSEDED_IDENTIFIERS: readonly string[] = [
  "0x30c249e6bff8bde41599f3510227ce45d6182345",
  "0x57cb5161a4b22cb8cecb3766b185e12aa990370f",
  "0xb6eadb92bcecc61d66f7b5eaa05a9b1d6b9f89cfcabefc7088625caf1afe6738",
  "0x1a999ba7d65eb904f8ff6769dbab16c02bcb27b7",
  "0x8075ec877039ba54ae3931c98c6f2014e0e18ede",
];

/**
 * Addresses and runtime code hashes of every known test deployment: `I`, `Entry`, and the runtime hashes of `C`, `R`
 * and `I`. `loadDeploymentManifest` refuses a canonical manifest that carries any of them.
 */
export const TEST_CANDIDATE_IDENTIFIERS: ReadonlySet<string> = new Set<string>([
  ...[candidateNodes, v050Nodes, legacyNodes].flatMap((nodes) => [
    nodes.I.address, nodes.Entry.address, nodes.C.runtime_codehash, nodes.R.runtime_codehash, nodes.I.runtime_codehash,
  ]),
  ...SUPERSEDED_IDENTIFIERS,
]);

/**
 * The test deployment candidate recorded in `deploy/glaux-k1-testnet-candidate.json`.
 *
 * The v0.6.0 candidate is unbroadcast, so `chains` is empty. Its addresses serve testing only, and
 * `canonical` is `false` in both the value and its type. The JSON file also contains the creation calldata.
 */
export const TESTNET_CANDIDATE_K1_MANIFEST: NonCanonicalDeploymentManifest = candidateManifest(candidateNodes, {});

/** Candidate manifests by protocol version for recovery of earlier deployments. */
export const TESTNET_CANDIDATE_MANIFESTS = Object.freeze({
  "0.6.0": TESTNET_CANDIDATE_K1_MANIFEST,
  "0.5.0": candidateManifest(v050Nodes, {}),
  "0.4.0": candidateManifest(legacyNodes, {
    "arbitrum-sepolia": { chain_id: 421614, date: "2026-12-10", init_hash: V040_CANDIDATE_INIT_HASH, nick: NICK },
    "base-sepolia": { chain_id: 84532, date: "2026-12-10", init_hash: V040_CANDIDATE_INIT_HASH, nick: NICK },
    "ethereum-sepolia": { chain_id: 11155111, date: "2026-12-10", init_hash: V040_CANDIDATE_INIT_HASH, nick: NICK },
  }),
});
