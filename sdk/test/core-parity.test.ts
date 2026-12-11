// SPDX-License-Identifier: MIT

/**
 * Parity of the SDK core with the repository: the Solidity constants, the committed vectors of `test/vectors` and
 * the deployment manifest of `deploy/`.
 *
 * Every expectation comes from a committed file or is recomputed here from first principles with a hasher written
 * for this test. Nothing is compared with the function under test alone.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";

import { keccak_256 } from "@noble/hashes/sha3";

import * as sdk from "../src/index.js";
import {
  type Address,
  type CallGasThresholdOptions,
  type Eip712Request,
  type Hex,
  type Hex32,
  ABI_SELECTORS,
  CALL_OVERHEAD,
  CALL_OVERHEAD_NEW_ACCOUNT,
  CF_LEN_MAX,
  CHALLENGE_LENGTH,
  CLONE_INIT_CODE_LENGTH,
  COMPACT_SELECTORS,
  CodecError,
  CommitmentError,
  ENTRYPOINT,
  NICK,
  NonCanonicalManifestError,
  PUBLISHED_SLOT,
  STORAGE_SLOTS,
  SignerError,
  TESTNET_CANDIDATE_K1_MANIFEST,
  TYPEHASHES,
  VOTE_TYPEHASH,
  ZERO_WORD,
  ballotVoteStructHash,
  birthDigest,
  birthStructHash,
  birthpqDigest,
  buildEip712TypedData,
  buildWebAuthnClientDataJson,
  bytesToHex,
  callGasThreshold,
  callHash,
  callsHash,
  checkModuleCode,
  checkPqVector,
  checksumAddress,
  cloneInitCode,
  configBallot,
  configDigest,
  configStructHash,
  configVoteStructHash,
  create2Address,
  decodeStateWord,
  deploymentInitHash,
  domainSeparator,
  eip712SigningDigest,
  eip712StructHash,
  eip712TypedDigest,
  hexToBytes,
  initHash,
  loadDeploymentManifest,
  messageBallot,
  messageDigest,
  messageStructHash,
  messageVoteStructHash,
  migraDigest,
  migraStructHash,
  pqRoot,
  pqcertDigest,
  pqcertStructHash,
  pqcertkeyDigest,
  pqmoduleDigest,
  pqmoduleStructHash,
  pqreservekeyDigest,
  pqspendDigest,
  pqspendStructHash,
  proofSigningHash,
  reserveConfigBallot,
  reserveConfigVoteStructHash,
  slotHash,
  spendBallot,
  spendDigest,
  spendStructHash,
  spendVoteStructHash,
  toUint,
  uintToBytes,
  useropBallot,
  useropDigest,
  useropStructHash,
  useropVoteStructHash,
  voteDigest,
  voteStructHash,
  voterSigningHash,
  webAuthnChallengeBase64Url,
  wrap,
} from "../src/index.js";

// ---------------------------------------------------------------------------------------------------------------
// Files.
// ---------------------------------------------------------------------------------------------------------------

const HERE: string = import.meta.dirname ?? path.join(process.cwd(), "test");
const REPO_ROOT = path.resolve(HERE, "..", "..");
const VECTOR_ROOT = path.join(REPO_ROOT, "test", "vectors");
const DEPLOYMENT_FILE = path.join(REPO_ROOT, "deploy", "glaux-k1-testnet-candidate.json");
const SOLIDITY_CONSTANTS_FILE = path.join(REPO_ROOT, "src", "lib", "GlauxConstants.sol");
const SOLIDITY_ACCOUNT_FILE = path.join(REPO_ROOT, "src", "GlauxAccount.sol");

interface ManifestEntry {
  readonly path: string;
  readonly sha256: string;
  readonly op: string;
  readonly count: string;
}

interface Vector {
  readonly id: string;
  readonly op: string;
  readonly pre: Record<string, any>;
  readonly expected: Record<string, any>;
}

const VECTOR_MANIFEST = JSON.parse(readFileSync(path.join(VECTOR_ROOT, "MANIFEST.json"), "utf8")) as {
  readonly format: string;
  readonly files: readonly ManifestEntry[];
};

/** The vectors of one committed file, checked against its manifest entry. */
function loadVectors(relative: string): readonly Vector[] {
  const entry = VECTOR_MANIFEST.files.find((file) => file.path === relative);
  assert.ok(entry, `${relative} is listed in the vector manifest`);
  const document = JSON.parse(readFileSync(path.join(VECTOR_ROOT, relative), "utf8")) as {
    readonly op: string;
    readonly vectors: readonly Vector[];
  };
  assert.equal(document.op, entry.op);
  assert.equal(document.vectors.length, Number(entry.count));
  assert.ok(document.vectors.length > 0);
  return document.vectors;
}

// ---------------------------------------------------------------------------------------------------------------
// Reference hashing, independent of the SDK.
// ---------------------------------------------------------------------------------------------------------------

function raw(hex: string): Buffer {
  assert.match(hex, /^0x(?:[0-9a-f]{2})*$/);
  return Buffer.from(hex.slice(2), "hex");
}

function hex(bytes: Uint8Array): string {
  return `0x${Buffer.from(bytes).toString("hex")}`;
}

function keccak(...parts: readonly Uint8Array[]): string {
  return hex(keccak_256(Buffer.concat(parts)));
}

function keccakText(text: string): string {
  return keccak(Buffer.from(text, "utf8"));
}

function uintWord(value: bigint | number | string): Buffer {
  return Buffer.from(BigInt(value).toString(16).padStart(64, "0"), "hex");
}

function addressWord(address: string): Buffer {
  return Buffer.concat([Buffer.alloc(12), raw(address)]);
}

/** `keccak256(0x19 || 0x00 || account || structHash)`. */
function referenceWrap(account: string, structHash: string): string {
  return keccak(Buffer.from([0x19, 0x00]), raw(account), raw(structHash));
}

interface TypedField {
  readonly name: string;
  readonly type: string;
}

type TypedTypes = Record<string, readonly TypedField[]>;

function encodeType(name: string, fields: readonly TypedField[]): string {
  return `${name}(${fields.map((field) => `${field.type} ${field.name}`).join(",")})`;
}

function encodeMember(type: string, value: unknown): Buffer {
  const array = /^(.+)\[([0-9]+)\]$/.exec(type);
  if (array) {
    assert.ok(Array.isArray(value));
    assert.equal(value.length, Number(array[2]));
    return raw(keccak(...value.map((item: unknown) => encodeMember(array[1] as string, item))));
  }
  if (type === "string") {
    return raw(keccakText(value as string));
  }
  if (type === "bytes32") {
    assert.equal((value as string).length, 66);
    return raw(value as string);
  }
  if (type === "address") {
    assert.equal((value as string).length, 42);
    return addressWord(value as string);
  }
  const uint = /^uint([0-9]+)$/.exec(type);
  assert.ok(uint, `member type ${type}`);
  assert.match(value as string, /^(?:0|[1-9][0-9]*)$/);
  const number = BigInt(value as string);
  assert.ok(number >> BigInt(uint[1] as string) === 0n);
  return uintWord(number);
}

/** EIP-712 `hashStruct`, written from the standard for flat structs. */
function hashStruct(types: TypedTypes, primaryType: string, message: Record<string, unknown>): string {
  const fields = types[primaryType];
  assert.ok(fields, `type ${primaryType}`);
  assert.deepEqual(Object.keys(message), fields.map((field) => field.name));
  return keccak(
    raw(keccakText(encodeType(primaryType, fields))),
    ...fields.map((field) => encodeMember(field.type, message[field.name])),
  );
}

function referenceTypedDigest(separator: string, structHash: string): string {
  return keccak(Buffer.from([0x19, 0x01]), raw(separator), raw(structHash));
}

function flipLastDigit(text: string): string {
  return text.slice(0, -1) + (text.endsWith("0") ? "1" : "0");
}

// ---------------------------------------------------------------------------------------------------------------
// The vector manifest.
// ---------------------------------------------------------------------------------------------------------------

describe("vector manifest", () => {
  it("lists 64 files outside machine/ and 12 inside, each present with its SHA-256", () => {
    assert.equal(VECTOR_MANIFEST.format, "glaux.manifest/1");
    const paths = VECTOR_MANIFEST.files.map((file) => file.path);
    assert.equal(new Set(paths).size, paths.length);
    const machine = paths.filter((file) => file.startsWith("machine/"));
    assert.equal(machine.length, 12);
    assert.equal(paths.length - machine.length, 64);
    for (const entry of VECTOR_MANIFEST.files) {
      const file = path.join(VECTOR_ROOT, entry.path);
      assert.ok(existsSync(file), `${entry.path} exists`);
      const digest = `0x${createHash("sha256").update(readFileSync(file)).digest("hex")}`;
      assert.equal(digest, entry.sha256, `${entry.path} matches its SHA-256`);
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Constants.
// ---------------------------------------------------------------------------------------------------------------


// v0.6 extends two module signing domains and introduces a readable kind-4 module vote.
const MODULE_TYPES = {
  MIGRA_TYPEHASH: "GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)",
  PQMODULE_TYPEHASH: "GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)",
  MODULE_CONFIG_VOTE_TYPEHASH: "GlauxModuleConfigVote(uint16 updateNonce,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)",
};

describe("constants", () => {
  const source = readFileSync(SOLIDITY_CONSTANTS_FILE, "utf8");
  const pattern = /constant\s+(\w+)\s*=\s*(uint256\(|bytes4\()?keccak256\(\s*"([^"]*)"\s*\)/g;
  const selectors = new Map<string, string>();
  const hashes = new Map<string, string>();
  const slots = new Map<string, string>();
  for (const match of source.matchAll(pattern)) {
    const name = match[1] as string;
    const preimage = keccakText(match[3] as string);
    if (match[2] === "bytes4(") {
      selectors.set(name, preimage.slice(0, 10));
    } else if (match[2] === "uint256(") {
      slots.set(name, hex(uintWord(BigInt(preimage) - 1n)));
    } else {
      hashes.set(name, preimage);
    }
  }
  if (!hashes.has("MODULE_CONFIG_VOTE_TYPEHASH")) {
    // When this checkout supplies v0.5 Solidity, verify its two retired hashes before extending the reference.
    for (const [name, type] of Object.entries(MODULE_TYPES)) {
      if (name !== "MODULE_CONFIG_VOTE_TYPEHASH") {
        assert.equal(hashes.get(name), keccakText(type.replace(",bytes32 initPolicyHash", "")), name);
      }
      hashes.set(name, keccakText(type));
    }
  }
  const exported = sdk as unknown as Record<string, unknown>;

  it("has the eleven compact selectors of the Solidity source", () => {
    assert.equal(Object.keys(COMPACT_SELECTORS).length, 11);
    assert.equal(new Set(Object.values(COMPACT_SELECTORS)).size, 11);
    for (const [name, value] of Object.entries(COMPACT_SELECTORS)) {
      assert.equal(value, selectors.get(name), name);
      assert.equal(exported[name], value, name);
    }
    assert.equal(selectors.size, 13);
    assert.equal(sdk.SEL_LAYOUT, selectors.get("SEL_LAYOUT"));
    assert.equal(sdk.CORE_LAYOUT, hashes.get("CORE_LAYOUT"));
    assert.equal(ABI_SELECTORS.ABI_DECODE_VALIDATION, selectors.get("SEL_DECODE_VALIDATION"));
  });

  it("has the thirteen ABI selectors of the canonical signatures", () => {
    const userOperation = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)";
    const signatures: Record<string, string> = {
      ABI_VALIDATE_USER_OP: `validateUserOp(${userOperation},bytes32,uint256)`,
      ABI_IS_VALID_SIGNATURE: "isValidSignature(bytes32,bytes)",
      ABI_SUPPORTS_INTERFACE: "supportsInterface(bytes4)",
      ABI_ON_ERC721_RECEIVED: "onERC721Received(address,address,uint256,bytes)",
      ABI_ON_ERC1155_RECEIVED: "onERC1155Received(address,address,uint256,uint256,bytes)",
      ABI_ON_ERC1155_BATCH_RECEIVED: "onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)",
      ABI_TOKENS_RECEIVED: "tokensReceived(address,address,address,uint256,bytes,bytes)",
      ABI_STATE: "state()",
      ABI_MODULE: "module()",
      ABI_INIT_HASH: "initHash()",
      ABI_PQ_ROOT: "pqRoot()",
      ABI_IS_PQ_MODE: "isPqMode()",
      ABI_DECODE_VALIDATION: "decodeValidation(uint8,bytes,bytes,bytes32)",
    };
    assert.deepEqual(Object.keys(ABI_SELECTORS).sort(), Object.keys(signatures).sort());
    assert.equal(Object.keys(ABI_SELECTORS).length, 13);
    for (const [name, signature] of Object.entries(signatures)) {
      assert.equal(exported[name], keccakText(signature).slice(0, 10), name);
      assert.equal((ABI_SELECTORS as Record<string, string>)[name], exported[name], name);
    }
    // Selectors fixed by the standards the account implements.
    assert.equal(ABI_SELECTORS.ABI_IS_VALID_SIGNATURE, "0x1626ba7e");
    assert.equal(ABI_SELECTORS.ABI_SUPPORTS_INTERFACE, "0x01ffc9a7");
    assert.equal(ABI_SELECTORS.ABI_ON_ERC721_RECEIVED, "0x150b7a02");
    assert.equal(ABI_SELECTORS.ABI_ON_ERC1155_RECEIVED, "0xf23a6e61");
    assert.equal(ABI_SELECTORS.ABI_ON_ERC1155_BATCH_RECEIVED, "0xbc197c81");
    assert.equal(ABI_SELECTORS.ABI_TOKENS_RECEIVED, "0x0023de29");
    assert.equal(sdk.IID_PQ_RESERVE, "0xc73bddda");
    assert.equal(BigInt(sdk.IID_PQ_RESERVE), BigInt(sdk.ABI_PQ_ROOT) ^ BigInt(sdk.ABI_IS_PQ_MODE));
  });

  it("has the twenty-one operational typehashes and the three domain hashes of the Solidity source", () => {
    assert.equal(Object.keys(TYPEHASHES).length, 21);
    assert.equal(new Set(Object.values(TYPEHASHES)).size, 21);
    for (const [name, value] of Object.entries(TYPEHASHES)) {
      assert.equal(value, hashes.get(name), name);
      assert.equal(exported[name], value, name);
    }
    const domain = ["DOMAIN_TYPEHASH", "DOMAIN_NAME_HASH", "DOMAIN_VERSION_HASH"];
    for (const name of domain) {
      assert.equal(exported[name], hashes.get(name), name);
    }
    assert.equal(hashes.size, 21 + domain.length + 1); // CORE_LAYOUT is also a hash of an ASCII preimage.
    assert.equal(sdk.DOMAIN_TYPEHASH, keccakText("EIP712Domain(string name,string version,address verifyingContract)"));
    assert.equal(sdk.DOMAIN_NAME_HASH, keccakText("Glaux"));
    assert.equal(sdk.DOMAIN_VERSION_HASH, keccakText("1"));
    assert.equal(VOTE_TYPEHASH, "0x4a8a28f80b35ca86b34528fe5e1952b42b71474a6d061d1753f340f9fca4f1dc");
    assert.ok(!("AUTHORIZE_TYPEHASH" in exported));
  });

  it("has the eight storage slots", () => {
    assert.equal(Object.keys(STORAGE_SLOTS).length, 8);
    assert.equal(new Set(Object.values(STORAGE_SLOTS)).size, 8);
    const expectedSlotNames = [
      "STATE_SLOT",
      "PQ_ROOT_SLOT",
      "MODULE_SLOT",
      "MODULE_HASH_SLOT",
      "PQ_SCHEME_SLOT",
      "PQ_SCHEME_HASH_SLOT",
      "PUBLISHED_SLOT",
      "INIT_POLICY_SLOT",
    ];
    assert.deepEqual([...slots.keys()].sort(), [...expectedSlotNames].sort());
    assert.equal(slots.size, 8);
    assert.equal(STORAGE_SLOTS.INIT_POLICY_SLOT, hex(uintWord(BigInt(keccakText("glaux.account.initPolicy")) - 1n)));
    for (const [name, value] of slots) {
      assert.equal((STORAGE_SLOTS as Record<string, string>)[name], value, name);
      assert.equal(exported[name], value, name);
    }
    assert.equal(PUBLISHED_SLOT, "0x950e3542763b5b6397dce247df4262e41d629b8ac6f68d02015a578f47699b6f");
    assert.equal(STORAGE_SLOTS.PUBLISHED_SLOT, PUBLISHED_SLOT);
  });

  it("names and versions the lockfile root like the package", () => {
    const read = (file: string): Record<string, unknown> =>
      JSON.parse(readFileSync(path.join(HERE, "..", file), "utf8")) as Record<string, unknown>;
    const pkg = read("package.json");
    const lock = read("package-lock.json");
    const root = (lock["packages"] as Record<string, Record<string, unknown>>)[""];
    assert.ok(root, "the lockfile has a root package");
    assert.equal(typeof pkg["name"], "string");
    assert.equal(typeof pkg["version"], "string");
    assert.equal(lock["name"], pkg["name"]);
    assert.equal(lock["version"], pkg["version"]);
    assert.equal(root["name"], pkg["name"]);
    assert.equal(root["version"], pkg["version"]);
  });

  it("has the two fixed addresses of the Solidity source", () => {
    assert.equal(checksumAddress(NICK), "0x4e59b44847b379578588920cA78FbF26c0B4956C");
    assert.equal(checksumAddress(ENTRYPOINT), "0x0000000071727De22E5E9d8BAf0edAc6f37da032");
    assert.ok(source.includes(checksumAddress(NICK)));
    assert.ok(source.includes(checksumAddress(ENTRYPOINT)));
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Call gas thresholds.
// ---------------------------------------------------------------------------------------------------------------

describe("call gas thresholds", () => {
  const source = readFileSync(SOLIDITY_ACCOUNT_FILE, "utf8");
  const solidityConstant = (name: string): number => {
    const match = new RegExp(`constant\\s+${name}\\s*=\\s*([0-9_]+)\\s*;`).exec(source);
    assert.ok(match, `${name} is declared in GlauxAccount.sol`);
    return Number((match[1] as string).replaceAll("_", ""));
  };
  const reference = (overhead: number, m: bigint): bigint => BigInt(overhead) + m + (m - 1n) / 63n;
  const budgets = [1n, 2n, 63n, 64n, 65n, 126n, 127n, 21_000n, 1_000_000n, 0xffff_ffffn] as const;

  it("has the two call overheads of the Solidity source", () => {
    assert.equal(CALL_OVERHEAD, solidityConstant("CALL_OVERHEAD"));
    assert.equal(CALL_OVERHEAD_NEW_ACCOUNT, solidityConstant("CALL_OVERHEAD_NEW_ACCOUNT"));
    assert.equal(CALL_OVERHEAD_NEW_ACCOUNT, 250_000);
    assert.ok(CALL_OVERHEAD_NEW_ACCOUNT > CALL_OVERHEAD);
    assert.equal(sdk.CALL_OVERHEAD_NEW_ACCOUNT, CALL_OVERHEAD_NEW_ACCOUNT);
  });

  it("takes the new-account overhead only when asked to", () => {
    for (const m of budgets) {
      const plain = reference(CALL_OVERHEAD, m);
      const created = reference(CALL_OVERHEAD_NEW_ACCOUNT, m);
      assert.equal(callGasThreshold(m), plain, `${m}`);
      assert.equal(callGasThreshold(m, undefined), plain, `${m}`);
      assert.equal(callGasThreshold(m, {}), plain, `${m}`);
      assert.equal(callGasThreshold(m, { newAccount: false }), plain, `${m}`);
      assert.equal(callGasThreshold(m, { newAccount: true }), created, `${m}`);
      assert.equal(created - plain, BigInt(CALL_OVERHEAD_NEW_ACCOUNT - CALL_OVERHEAD), `${m}`);
    }
    // The least x with x - floor(x / 64) >= m, the gas from which EIP-150 forwards m.
    for (const m of budgets) {
      const x = callGasThreshold(m, { newAccount: true }) - BigInt(CALL_OVERHEAD_NEW_ACCOUNT);
      assert.ok(x - x / 64n >= m, `${m}`);
      assert.ok(x - 1n - (x - 1n) / 64n < m, `${m}`);
    }
  });

  it("refuses options that are not an object with a boolean newAccount", () => {
    const refusedOptions: readonly unknown[] = [
      null,
      [],
      "x",
      1,
      true,
      new Uint8Array(1),
      { newAccount: "true" },
      { newAccount: 1 },
      { newAccount: null },
      { other: true },
      { newaccount: true },
    ];
    for (const options of refusedOptions) {
      assert.throws(
        () => callGasThreshold(1n, options as CallGasThresholdOptions),
        CodecError,
        JSON.stringify(options) ?? String(options),
      );
    }
    assert.throws(() => callGasThreshold(0n, { newAccount: true }), CodecError);
    assert.throws(() => callGasThreshold(0x1_0000_0000n, { newAccount: true }), CodecError);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Clone code and CREATE2.
// ---------------------------------------------------------------------------------------------------------------

describe("clone code and CREATE2 address", () => {
  it("matches commit.initHash", () => {
    for (const vector of loadVectors("commit/commit-initHash.json")) {
      const code = cloneInitCode(vector.pre.impl);
      assert.equal(code.length, 62, vector.id);
      assert.equal(code.length, CLONE_INIT_CODE_LENGTH);
      assert.equal(bytesToHex(code), vector.expected.initCode, vector.id);
      assert.equal(initHash(vector.pre.impl), vector.expected.value, vector.id);
      assert.equal(initHash(vector.pre.impl), keccak(raw(vector.expected.initCode)), vector.id);
    }
  });

  it("matches commit.create2Address", () => {
    for (const vector of loadVectors("commit/commit-create2Address.json")) {
      const address = create2Address(vector.pre.salt, vector.pre.initHash);
      assert.equal(address, vector.expected.value, vector.id);
      const reference = keccak(Buffer.from([0xff]), raw(NICK), raw(vector.pre.salt), raw(vector.pre.initHash));
      assert.equal(address, `0x${reference.slice(26)}`, vector.id);
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Deployment manifest.
// ---------------------------------------------------------------------------------------------------------------

describe("deployment manifest", () => {
  const text = readFileSync(DEPLOYMENT_FILE, "utf8");
  const file = (): Record<string, any> => JSON.parse(text) as Record<string, any>;
  const optIn = { allowNonCanonical: true } as const;
  const roles = ["F", "V", "C", "R", "I", "Entry"] as const;
  const pinnedInitHash = "0xbd6395082d01ccc117201e039861fec195ca8abc740682d61df84285839a6ce6";
  /** Flip the case of the first hex letter of an EIP-55 address: the checksum no longer holds. */
  const breakChecksum = (address: string): string => {
    const index = address.slice(2).search(/[a-fA-F]/) + 2;
    const letter = address.charAt(index);
    const flipped = letter === letter.toLowerCase() ? letter.toUpperCase() : letter.toLowerCase();
    return address.slice(0, index) + flipped + address.slice(index + 1);
  };

  it("preserves historical manifest lookup and opt-in for each release", () => {
    const legacy = sdk.TESTNET_CANDIDATE_MANIFESTS["0.4.0"];
    assert.equal(deploymentInitHash(loadDeploymentManifest(legacy, optIn)), "0xe69d9c52a1a0b2399091e19a04441cd563c78e1dba278dd28cebdb5b5e428952");
    assert.deepEqual(Object.values(legacy.chains).map((chain) => chain.chain_id), [421614, 84532, 11155111]);
    assert.throws(() => loadDeploymentManifest({ ...legacy, canonical: true }), /known non-canonical/);
    const previous = sdk.TESTNET_CANDIDATE_MANIFESTS["0.5.0"];
    assert.equal(deploymentInitHash(loadDeploymentManifest(previous, optIn)), "0xe7aa4c93f7865c4eabfa5d1c7c58b2daea3024f58bb060142f3e83c6b274bd7a");
    assert.deepEqual(previous.chains, {});
    assert.throws(() => loadDeploymentManifest({ ...previous, canonical: true }), /known non-canonical/);
    assert.equal(sdk.TESTNET_CANDIDATE_MANIFESTS["0.6.0"], TESTNET_CANDIDATE_K1_MANIFEST);
  });

  it("checks candidate creation templates against the frozen compiler lock", () => {
    const lock = JSON.parse(readFileSync(path.join(REPO_ROOT, "codehash.lock"), "utf8")) as {
      contracts: { name: string; initcode_keccak: Hex; runtime_keccak: Hex; canonical: boolean }[];
    };
    for (const step of file().steps) {
      const entry = lock.contracts.find((contract) => contract.name === step.contract);
      assert.ok(entry);
      assert.equal(entry.canonical, false);
      const creation = hexToBytes(step.calldata).subarray(32);
      const template = creation.subarray(0, creation.length - 32 * step.constructor_args.length);
      assert.equal(keccak(template), entry.initcode_keccak);
      if (step.constructor_args.length === 0) assert.equal(step.runtime_codehash, entry.runtime_keccak);
    }
  });

  it("refuses the test deployment without an explicit opt-in", () => {
    assert.equal(file().canonical, false);
    const refused = (error: unknown): boolean =>
      error instanceof NonCanonicalManifestError && error.code === "NON_CANONICAL_MANIFEST";
    assert.throws(() => loadDeploymentManifest(file()), refused);
    assert.throws(() => loadDeploymentManifest(text), refused);
    assert.throws(() => loadDeploymentManifest(file(), {}), refused);
    assert.throws(() => loadDeploymentManifest(file(), { allowNonCanonical: false }), refused);
    assert.throws(() => loadDeploymentManifest({ ...file(), canonical: "true" }), refused);
    const withoutFlag = file();
    delete withoutFlag.canonical;
    assert.throws(() => loadDeploymentManifest(withoutFlag), refused);
  });

  it("does not accept the test deployment relabelled as canonical", () => {
    assert.throws(
      () => loadDeploymentManifest({ ...TESTNET_CANDIDATE_K1_MANIFEST, canonical: true }),
      { name: "CodecError", message: "known non-canonical test deployment cannot be loaded as canonical" },
    );
    assert.throws(() => loadDeploymentManifest({ ...file(), canonical: true }), CodecError);
    assert.throws(() => loadDeploymentManifest({ ...file(), canonical: true }, optIn), CodecError);
  });

  it("loads the committed file into the embedded constant", () => {
    const loaded = loadDeploymentManifest(file(), optIn);
    assert.equal(loaded.canonical, false);
    assert.equal(TESTNET_CANDIDATE_K1_MANIFEST.canonical, false);
    assert.deepEqual(loaded, TESTNET_CANDIDATE_K1_MANIFEST);
    assert.deepEqual(loadDeploymentManifest(text, optIn), TESTNET_CANDIDATE_K1_MANIFEST);
    assert.ok(Object.isFrozen(TESTNET_CANDIDATE_K1_MANIFEST));
    assert.ok(Object.isFrozen(TESTNET_CANDIDATE_K1_MANIFEST.addresses));
    assert.ok(Object.isFrozen(TESTNET_CANDIDATE_K1_MANIFEST.nick_dag.nodes));
  });

  it("pins the addresses and runtime code hashes of F, V, C, R, I and Entry", () => {
    const source = file();
    const manifest = TESTNET_CANDIDATE_K1_MANIFEST;
    assert.equal(manifest.nick_dag.nodes.length, roles.length);
    assert.equal(manifest.deployer, NICK);
    roles.forEach((role, index) => {
      const node = manifest.nick_dag.nodes[index];
      assert.ok(node);
      const step = source.steps[index];
      assert.equal(step.role, role);
      assert.equal(node.role, role === "Entry" ? "E" : role);
      assert.equal(node.contract, step.contract);
      assert.equal(manifest.addresses[role], source.addresses[role].toLowerCase(), role);
      assert.equal(checksumAddress(manifest.addresses[role]), source.addresses[role], role);
      assert.equal(node.address, manifest.addresses[role], role);
      assert.equal(node.runtime_codehash, step.runtime_codehash, role);
      assert.equal(node.initcode_keccak, step.initcode_keccak, role);
      assert.equal(node.salt, step.salt, role);
      assert.equal(node.salt, keccakText(`glaux/deploy/v1/${node.role}`), role);
      assert.equal(node.initcode_keccak, keccak(raw(step.calldata).subarray(32)), role);
      assert.equal(create2Address(node.salt, node.initcode_keccak, manifest.deployer), node.address, role);
      assert.equal(node.initcode_keccak, source.nick_dag.nodes[index].initcode_keccak, role);
      assert.equal(node.runtime_codehash, source.nick_dag.nodes[index].runtime_codehash, role);
    });
    assert.equal(manifest.addresses.I, "0x91cc8b13a3860f6b35ddb2e6860825e833b0dc06");
    assert.equal(manifest.addresses.Entry, "0x1338667649bbfb818ee6d9f938cf34c3f722b79f");
    assert.deepEqual(manifest.nick_dag.nodes[5]?.args, [manifest.addresses.I]);
    // The file states no salt scheme, and the constant repeats none.
    assert.equal(source.nick_dag.salt_scheme, undefined);
    assert.ok(!Object.hasOwn(manifest.nick_dag, "salt_scheme"));
    const described = file();
    described.nick_dag.salt_scheme = "keccak256(glaux/deploy/v1/<role>)";
    assert.equal(loadDeploymentManifest(described, optIn).nick_dag.salt_scheme, described.nick_dag.salt_scheme);
    assert.equal(manifest.pins.P256_SOFT_HASH.value, manifest.nick_dag.nodes[0]?.runtime_codehash);
    assert.equal(manifest.pins.SLH_VERIFIER_HASH.value, manifest.nick_dag.nodes[1]?.runtime_codehash);
    assert.equal(manifest.pins.CHECKS_HASH.value, manifest.nick_dag.nodes[2]?.runtime_codehash);
    assert.equal(manifest.pins.COLD_HASH.value, manifest.nick_dag.nodes[3]?.runtime_codehash);
    for (const [name, pin] of Object.entries(manifest.pins)) {
      assert.equal(pin.value, source.pins[name].value, name);
      assert.deepEqual(pin.embedded_in, source.pins[name].embedded_in, name);
    }
  });

  it("matches the unbroadcast candidate and its clone creation hash", () => {
    const source = file();
    const manifest = TESTNET_CANDIDATE_K1_MANIFEST;
    assert.equal(initHash(manifest.addresses.I), pinnedInitHash);
    assert.equal(deploymentInitHash(manifest), pinnedInitHash);
    assert.equal(keccak(cloneInitCode(manifest.addresses.I)), pinnedInitHash);
    assert.equal(sdk.CANDIDATE_INIT_HASH, pinnedInitHash);
    assert.deepEqual(source.chains ?? {}, {});
    assert.deepEqual(manifest.chains, {});
    assert.ok(Object.isFrozen(manifest.chains));
  });

  it("accepts manifests with omitted or empty network records", () => {
    const source = file();
    delete source.chains;
    assert.deepEqual(loadDeploymentManifest(source, optIn).chains, {});
    assert.deepEqual(loadDeploymentManifest({ ...source, chains: {} }, optIn).chains, {});
  });

  it("validates the networks a broadcast records against the clone creation hash and the steps", () => {
    const withBroadcastRecords = (): Record<string, any> => {
      const source = file();
      const record = (chain_id: number) => ({
        chain_id,
        date: "2026-12-10",
        init_hash: pinnedInitHash,
        nick: source.deployer,
        steps: structuredClone(source.steps),
      });
      return { ...source, chains: { "base-sepolia": record(84532), "arbitrum-sepolia": record(421614) } };
    };
    const loaded = loadDeploymentManifest(withBroadcastRecords(), optIn);
    assert.equal(loaded.chains["base-sepolia"]?.chain_id, 84532);
    assert.equal(loaded.chains["arbitrum-sepolia"]?.chain_id, 421614);
    const withoutSteps = withBroadcastRecords();
    delete withoutSteps.chains["base-sepolia"].steps;
    assert.equal(loadDeploymentManifest(withoutSteps, optIn).chains["base-sepolia"]?.init_hash, pinnedInitHash);

    const tampered = (change: (source: Record<string, any>) => void): Record<string, any> => {
      const source = withBroadcastRecords();
      change(source);
      return source;
    };
    const cases: readonly ((source: Record<string, any>) => void)[] = [
      (source) => {
        source.chains["base-sepolia"].init_hash = flipLastDigit(source.chains["base-sepolia"].init_hash);
      },
      (source) => {
        source.chains["base-sepolia"].init_hash = "0x8447dabf3bee9808548b9786b3c393767b54c849979d11fe8a23300f36d0efe9";
      },
      (source) => {
        source.chains["base-sepolia"].chain_id = source.chains["arbitrum-sepolia"].chain_id;
      },
      (source) => {
        source.chains["base-sepolia"].chain_id = 0;
      },
      (source) => {
        source.chains["base-sepolia"].chain_id = "84532";
      },
      (source) => {
        source.chains["base-sepolia"].date = "09-12-2026";
      },
      (source) => {
        source.chains["base-sepolia"].nick = source.addresses.F;
      },
      (source) => {
        source.chains["base-sepolia"].steps[4].address = source.addresses.Entry;
      },
      (source) => {
        source.chains["base-sepolia"].steps[4].address = breakChecksum(source.chains["base-sepolia"].steps[4].address);
      },
      (source) => {
        source.chains["base-sepolia"].nick = breakChecksum(source.chains["base-sepolia"].nick);
      },
      (source) => {
        source.chains["base-sepolia"].steps[5].runtime_codehash = source.pins.CHECKS_HASH.value;
      },
      (source) => {
        source.chains["base-sepolia"].steps[1].role = "C";
      },
      (source) => {
        source.chains["base-sepolia"].steps.pop();
      },
      (source) => {
        source.chains["Base Sepolia"] = source.chains["base-sepolia"];
        delete source.chains["base-sepolia"];
      },
      (source) => {
        source.chains = [];
      },
    ];
    for (const [index, change] of cases.entries()) {
      assert.throws(() => loadDeploymentManifest(tampered(change), optIn), CodecError, `chains case ${index}`);
    }
  });

  it("refuses a manifest that disagrees with itself", () => {
    const tampered = (change: (source: Record<string, any>) => void): Record<string, any> => {
      const source = file();
      change(source);
      return source;
    };
    const cases: readonly ((source: Record<string, any>) => void)[] = [
      (source) => {
        source.addresses.F = source.addresses.V;
      },
      (source) => {
        source.addresses.I = breakChecksum(source.addresses.I);
      },
      (source) => {
        source.addresses.Entry = breakChecksum(source.addresses.Entry);
      },
      (source) => {
        source.steps[4].address = breakChecksum(source.steps[4].address);
      },
      (source) => {
        source.addresses.I = source.addresses.I.slice(0, -2);
      },
      (source) => {
        source.addresses.X = source.addresses.F;
      },
      (source) => {
        source.nick_dag.nodes[0].salt = flipLastDigit(source.nick_dag.nodes[0].salt);
      },
      (source) => {
        source.nick_dag.nodes[4].initcode_keccak = flipLastDigit(source.nick_dag.nodes[4].initcode_keccak);
      },
      (source) => {
        source.nick_dag.nodes[2].args.reverse();
      },
      (source) => {
        source.nick_dag.nodes[5].runtime_codehash = "0x30eae6c6";
      },
      (source) => {
        source.pins.COLD_HASH.value = source.pins.CHECKS_HASH.value;
      },
      (source) => {
        source.pins.CHECKS_HASH.value = "0x1234";
      },
      (source) => {
        source.nick_dag.salt_scheme = 7;
      },
      (source) => {
        source.steps[1].calldata = flipLastDigit(source.steps[1].calldata);
      },
      (source) => {
        source.deployer = source.addresses.F;
      },
      (source) => {
        source.schema = "create2-dag-manifest/2";
      },
      (source) => {
        source.deployable = false;
      },
      (source) => {
        delete source.checks_hash.mode;
      },
      (source) => {
        source.checks_hash.addresses.F = source.addresses.V;
      },
      (source) => {
        source.checks_hash.pins.CHECKS_HASH = source.pins.COLD_HASH.value;
      },
      (source) => {
        delete source.nick_dag.nodes[2].args;
      },
      (source) => {
        source.steps[1].to = source.addresses.F;
      },
      (source) => {
        source.steps[1].role = "C";
      },
      (source) => {
        source.steps[1].contract = "Cold";
      },
    ];
    for (const [index, change] of cases.entries()) {
      assert.throws(() => loadDeploymentManifest(tampered(change), optIn), CodecError, `case ${index}`);
    }
    assert.throws(() => loadDeploymentManifest("{", optIn), CodecError);
    assert.throws(() => loadDeploymentManifest([], optIn), CodecError);
    assert.throws(() => loadDeploymentManifest(null, optIn), CodecError);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Digests.
// ---------------------------------------------------------------------------------------------------------------

const BIRTH = loadVectors("digest/digest-birth.json");
const CONFIG = loadVectors("digest/digest-config.json");
const SPEND = loadVectors("digest/digest-spend.json");
const USEROP = loadVectors("digest/digest-userOp.json");
const MESSAGE = loadVectors("digest/digest-message.json");
const PQCERT = loadVectors("digest/digest-pqCert.json");
const MIGRA = loadVectors("digest/digest-migra.json");
const PQSPEND = loadVectors("digest/digest-pqSpend.json");
const PQMODULE = loadVectors("digest/digest-pqModule.json");
const AUTHORIZE = loadVectors("digest/digest-authorize.json");

/** A deterministic seat for a vector: an index from 0 to 3 and the slot hash of a kind 3 key. */
function seatOf(vector: Vector, position: number): { voterIndex: number; voterSlotHash: Hex32 } {
  return { voterIndex: position % 4, voterSlotHash: slotHash(3, vector.pre.account) };
}

describe("account digests", () => {
  it("wraps with EIP-191 version 0 and the account", () => {
    for (const vector of [...BIRTH, ...CONFIG, ...SPEND, ...USEROP, ...MESSAGE, ...PQCERT, ...MIGRA]) {
      const { account } = vector.pre;
      const { structHash, value } = vector.expected;
      assert.equal(wrap(account, structHash), value, vector.id);
      assert.equal(wrap(raw(account), raw(structHash)), value, vector.id);
      assert.equal(referenceWrap(account, structHash), value, vector.id);
      const personal = keccak(Buffer.from("\x19Ethereum Signed Message:\n32", "latin1"), raw(structHash));
      assert.notEqual(wrap(account, structHash), personal, vector.id);
    }
  });

  it("matches digest.call and digest.calls", () => {
    for (const vector of loadVectors("digest/digest-call.json")) {
      const call = { ...vector.pre, value: BigInt(vector.pre.value), minCallGas: BigInt(vector.pre.minCallGas) };
      assert.equal(callHash(call as never), vector.expected.value, vector.id);
    }
    for (const vector of loadVectors("digest/digest-calls.json")) {
      const calls = vector.pre.calls.map((call: Record<string, string>) => ({
        ...call,
        value: BigInt(call.value as string),
        minCallGas: BigInt(call.minCallGas as string),
      }));
      assert.equal(callsHash(calls), vector.expected.value, vector.id);
    }
    assert.equal(callsHash([]), keccak());
  });

  it("matches digest.spend, digest.userOp and digest.message", () => {
    for (const vector of SPEND) {
      const p = vector.pre;
      const fields = [BigInt(p.chainId), BigInt(p.nonce), BigInt(p.validUntil), p.callsHash] as const;
      assert.equal(spendStructHash(...fields), vector.expected.structHash, vector.id);
      assert.equal(spendDigest(p.account, ...fields), vector.expected.value, vector.id);
    }
    for (const vector of USEROP) {
      const p = vector.pre;
      assert.equal(useropStructHash(p.userOpHash, BigInt(p.validUntil)), vector.expected.structHash, vector.id);
      assert.equal(useropDigest(p.account, p.userOpHash, BigInt(p.validUntil)), vector.expected.value, vector.id);
    }
    for (const vector of MESSAGE) {
      const p = vector.pre;
      const fields = [BigInt(p.chainId), p.hash, BigInt(p.validUntil)] as const;
      assert.equal(messageStructHash(...fields), vector.expected.structHash, vector.id);
      assert.equal(messageDigest(p.account, ...fields), vector.expected.value, vector.id);
    }
  });

  it("matches digest.config and digest.birth", () => {
    for (const vector of CONFIG) {
      const p = vector.pre;
      const fields = [Number(p.updateNonce), Number(p.op), Number(p.index), p.subject, p.newSalt] as const;
      assert.equal(configStructHash(...fields), vector.expected.structHash, vector.id);
      assert.equal(configDigest(p.account, ...fields), vector.expected.value, vector.id);
    }
    for (const vector of BIRTH) {
      const p = vector.pre;
      assert.equal(birthStructHash(p.c, Number(p.index), p.subject), vector.expected.structHash, vector.id);
      assert.equal(birthDigest(p.account, p.c, Number(p.index), p.subject), vector.expected.value, vector.id);
    }
  });

  it("matches digest.pqCert, digest.migra, digest.pqSpend and digest.pqModule", () => {
    for (const vector of PQCERT) {
      const p = vector.pre;
      assert.equal(pqcertStructHash(p.oldPqRoot, p.newPqRoot), vector.expected.structHash, vector.id);
      assert.equal(pqcertDigest(p.account, p.oldPqRoot, p.newPqRoot), vector.expected.value, vector.id);
    }
    for (const vector of MIGRA) {
      const p = vector.pre;
      const fields = [p.pqRoot, p.module, p.moduleCodeHash, p.initPolicyHash ?? ZERO_WORD] as const;
      const hash = keccak(raw(keccakText(MODULE_TYPES.MIGRA_TYPEHASH)),
        raw(fields[0]), addressWord(fields[1]), raw(fields[2]), raw(fields[3]));
      assert.equal(migraStructHash(...fields), hash, vector.id);
      assert.equal(migraDigest(p.account, ...fields), referenceWrap(p.account, hash), vector.id);
      if (p.initPolicyHash !== undefined) assert.equal(hash, vector.expected.structHash, vector.id);
    }
    for (const vector of PQSPEND) {
      const p = vector.pre;
      const fields = [p.pqRoot, BigInt(p.chainId), BigInt(p.nonce), BigInt(p.validUntil), p.callsHash] as const;
      assert.equal(pqspendStructHash(...fields), vector.expected.structHash, vector.id);
      assert.equal(pqspendDigest(p.account, ...fields), vector.expected.value, vector.id);
    }
    for (const vector of PQMODULE) {
      const p = vector.pre;
      const fields = [p.pqRoot, Number(p.moduleEpoch), p.module, p.moduleCodeHash, p.initPolicyHash ?? ZERO_WORD] as const;
      const hash = keccak(raw(keccakText(MODULE_TYPES.PQMODULE_TYPEHASH)),
        raw(fields[0]), uintWord(fields[1]), addressWord(fields[2]), raw(fields[3]), raw(fields[4]));
      assert.equal(pqmoduleStructHash(...fields), hash, vector.id);
      assert.equal(pqmoduleDigest(p.account, ...fields), referenceWrap(p.account, hash), vector.id);
      if (p.initPolicyHash !== undefined) assert.equal(hash, vector.expected.structHash, vector.id);
    }
  });

  it("computes the three PQ possession digests from the Solidity type strings", () => {
    const certKey = keccakText("GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)");
    const birthPq = keccakText("GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)");
    const reserveKey = keccakText(
      "GlauxPqReserveKey(bytes32 configDigest,bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 keyId)",
    );
    PQCERT.forEach((vector, position) => {
      const { account, oldPqRoot, newPqRoot } = vector.pre;
      const index = position % 4;
      const subject = vector.expected.structHash;
      assert.equal(
        pqcertkeyDigest(account, oldPqRoot, newPqRoot, index, subject),
        referenceWrap(account, keccak(raw(certKey), raw(oldPqRoot), raw(newPqRoot), uintWord(index), raw(subject))),
        vector.id,
      );
      const digest = vector.expected.value;
      assert.equal(
        pqreservekeyDigest(account, digest, oldPqRoot, newPqRoot, index, subject),
        referenceWrap(
          account,
          keccak(raw(reserveKey), raw(digest), raw(oldPqRoot), raw(newPqRoot), uintWord(index), raw(subject)),
        ),
        vector.id,
      );
    });
    for (const vector of BIRTH) {
      const { account, c, index, subject } = vector.pre;
      assert.equal(
        birthpqDigest(account, c, Number(index), subject),
        referenceWrap(account, keccak(raw(birthPq), raw(c), uintWord(index), raw(subject))),
        vector.id,
      );
      assert.notEqual(birthpqDigest(account, c, Number(index), subject), vector.expected.value, vector.id);
    }
  });
});

describe("votes and proofs of possession", () => {
  const voteTypehash = keccakText("GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)");

  it("wraps the vote of kinds 1 to 3 around the wrapped operation digest", () => {
    SPEND.forEach((vector, position) => {
      const p = vector.pre;
      const { voterIndex, voterSlotHash } = seatOf(vector, position);
      const fields = [BigInt(p.chainId), BigInt(p.nonce), BigInt(p.validUntil), p.callsHash] as const;
      const operationDigest = vector.expected.value;
      const inner = keccak(raw(voteTypehash), raw(operationDigest), uintWord(voterIndex), raw(voterSlotHash));
      const vote = referenceWrap(p.account, inner);
      assert.equal(voteStructHash(operationDigest, voterIndex, voterSlotHash), inner, vector.id);
      assert.equal(voteDigest(p.account, operationDigest, voterIndex, voterSlotHash), vote, vector.id);
      assert.notEqual(vote, operationDigest, vector.id);
      assert.notEqual(vote, vector.expected.structHash, vector.id);

      const ballot = spendBallot(p.account, ...fields);
      assert.equal(ballot.account, p.account.toLowerCase(), vector.id);
      assert.equal(ballot.digest, operationDigest, vector.id);
      for (const kind of [1, 2, 3]) {
        assert.equal(voterSigningHash(ballot, kind, voterIndex, voterSlotHash), vote, vector.id);
      }
      const readable = spendVoteStructHash(...fields, voterIndex, voterSlotHash);
      assert.equal(ballotVoteStructHash(ballot, voterIndex, voterSlotHash), readable, vector.id);
      assert.equal(
        voterSigningHash(ballot, 4, voterIndex, voterSlotHash),
        referenceTypedDigest(domainSeparator(p.account), readable),
        vector.id,
      );
      // A vote is bound to its seat.
      assert.notEqual(voteDigest(p.account, operationDigest, (voterIndex + 1) % 4, voterSlotHash), vote, vector.id);
      assert.notEqual(voteDigest(p.account, operationDigest, voterIndex, operationDigest), vote, vector.id);
      assert.throws(() => voteDigest(operationDigest, p.account, voterIndex, voterSlotHash), CodecError);
      assert.throws(() => voterSigningHash(ballot, 0, voterIndex, voterSlotHash), SignerError);
      assert.throws(() => voterSigningHash(ballot, 5, voterIndex, voterSlotHash), SignerError);
    });
  });

  it("builds the ballots of the other operations on their vector digests", () => {
    USEROP.forEach((vector, position) => {
      const p = vector.pre;
      const { voterIndex, voterSlotHash } = seatOf(vector, position);
      const ballot = useropBallot(p.account, p.userOpHash, BigInt(p.validUntil));
      assert.equal(ballot.account, p.account.toLowerCase(), vector.id);
      assert.equal(ballot.digest, vector.expected.value, vector.id);
      assert.equal(
        ballotVoteStructHash(ballot, voterIndex, voterSlotHash),
        useropVoteStructHash(p.userOpHash, BigInt(p.validUntil), voterIndex, voterSlotHash),
        vector.id,
      );
    });
    MESSAGE.forEach((vector, position) => {
      const p = vector.pre;
      const { voterIndex, voterSlotHash } = seatOf(vector, position);
      const fields = [BigInt(p.chainId), p.hash, BigInt(p.validUntil)] as const;
      const ballot = messageBallot(p.account, ...fields);
      assert.equal(ballot.account, p.account.toLowerCase(), vector.id);
      assert.equal(ballot.digest, vector.expected.value, vector.id);
      assert.equal(
        ballotVoteStructHash(ballot, voterIndex, voterSlotHash),
        messageVoteStructHash(...fields, voterIndex, voterSlotHash),
        vector.id,
      );
    });
    CONFIG.forEach((vector, position) => {
      const p = vector.pre;
      const { voterIndex, voterSlotHash } = seatOf(vector, position);
      const fields = [Number(p.updateNonce), Number(p.op), Number(p.index), p.subject, p.newSalt] as const;
      if (Number(p.op) === 4 || Number(p.op) === 5) {
        assert.throws(() => configBallot(p.account, ...fields), SignerError, vector.id);
        return;
      }
      const ballot = configBallot(p.account, ...fields);
      assert.equal(ballot.account, p.account.toLowerCase(), vector.id);
      assert.equal(ballot.digest, vector.expected.value, vector.id);
      assert.equal(
        ballotVoteStructHash(ballot, voterIndex, voterSlotHash),
        configVoteStructHash(...fields, voterIndex, voterSlotHash),
        vector.id,
      );
    });
  });

  it("votes INIT_RESERVE on the configuration digest of the new root", () => {
    CONFIG.forEach((vector, position) => {
      const p = vector.pre;
      const { voterIndex, voterSlotHash } = seatOf(vector, position);
      const keyIds = [p.subject, ZERO_WORD, p.newSalt, vector.expected.structHash];
      const epoch = 1 + position;
      const ballot = reserveConfigBallot(p.account, Number(p.updateNonce), p.subject, epoch, keyIds, p.newSalt);
      assert.equal(ballot.account, p.account.toLowerCase(), vector.id);
      const root = pqRoot(epoch, keyIds);
      assert.equal(root, keccak(Buffer.from([0x12]), uintWord(epoch).subarray(28), ...keyIds.map(raw)), vector.id);
      assert.equal(
        ballot.digest,
        referenceWrap(p.account, configStructHash(Number(p.updateNonce), 4, 0, root, p.newSalt)),
        vector.id,
      );
      assert.equal(
        ballotVoteStructHash(ballot, voterIndex, voterSlotHash),
        reserveConfigVoteStructHash(
          Number(p.updateNonce),
          p.subject,
          epoch,
          keyIds,
          p.newSalt,
          voterIndex,
          voterSlotHash,
        ),
        vector.id,
      );
    });
  });

  it("wraps a birth or candidate proof once, with no vote struct", () => {
    for (const vector of [...BIRTH, ...CONFIG]) {
      const { account } = vector.pre;
      const { structHash, value } = vector.expected;
      for (const kind of [1, 2, 3]) {
        assert.equal(proofSigningHash(account, kind, structHash), value, vector.id);
      }
      const typed = referenceTypedDigest(domainSeparator(account), structHash);
      assert.equal(proofSigningHash(account, 4, structHash), typed, vector.id);
      assert.notEqual(typed, value, vector.id);
      assert.notEqual(voteDigest(account, value, 0, structHash), value, vector.id);
      assert.throws(() => proofSigningHash(account, 0, structHash), SignerError);
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------
// EIP-712 typed data of kind 4.
// ---------------------------------------------------------------------------------------------------------------

describe("EIP-712 typed data of kind 4", () => {
  const typehashOf: Record<string, string> = {
    GlauxBirth: TYPEHASHES.BIRTH_TYPEHASH,
    GlauxConfig: TYPEHASHES.CONFIG_TYPEHASH,
    GlauxConfigVote: TYPEHASHES.CONFIG_VOTE_TYPEHASH,
    GlauxModuleConfigVote: TYPEHASHES.MODULE_CONFIG_VOTE_TYPEHASH,
    GlauxReserveConfigVote: TYPEHASHES.RESERVE_CONFIG_VOTE_TYPEHASH,
    GlauxSpendVote: TYPEHASHES.SPEND_VOTE_TYPEHASH,
    GlauxUserOpVote: TYPEHASHES.USEROP_VOTE_TYPEHASH,
    GlauxMessageVote: TYPEHASHES.MESSAGE_VOTE_TYPEHASH,
  };
  const covered = new Set<string>();

  /** Hash the payload as a wallet would and compare with what the contracts compute. */
  function checkPayload(account: Hex, request: Eip712Request, label: string, expectedStructHash?: string): void {
    const payload = buildEip712TypedData(account, request);
    const wire = JSON.parse(JSON.stringify(payload)) as {
      domain: Record<string, unknown>;
      types: TypedTypes;
      primaryType: string;
      message: Record<string, unknown>;
    };
    assert.equal(wire.primaryType, request.primaryType, label);
    assert.deepEqual(Object.keys(wire.types).sort(), ["EIP712Domain", request.primaryType].sort(), label);
    assert.deepEqual(
      wire.types.EIP712Domain,
      [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "verifyingContract", type: "address" },
      ],
      label,
    );
    assert.deepEqual(wire.domain, { name: "Glaux", version: "1", verifyingContract: account }, label);
    assert.ok(!("chainId" in wire.domain), label);
    const fields = wire.types[request.primaryType];
    assert.ok(fields, label);
    assert.equal(keccakText(encodeType(request.primaryType, fields)), typehashOf[request.primaryType], label);

    const structHash = hashStruct(wire.types, wire.primaryType, wire.message);
    assert.equal(structHash, eip712StructHash(request), label);
    if (expectedStructHash !== undefined) {
      assert.equal(structHash, expectedStructHash, label);
    }
    const separator = hashStruct(wire.types, "EIP712Domain", wire.domain);
    assert.equal(separator, domainSeparator(account), label);
    const digest = referenceTypedDigest(separator, structHash);
    assert.equal(digest, eip712TypedDigest(account, structHash), label);
    assert.equal(digest, eip712SigningDigest(account, request), label);
    covered.add(request.primaryType);
  }

  it("has a chain-agnostic domain separator that matches digest.authorize", () => {
    for (const vector of AUTHORIZE) {
      const { account, digest } = vector.pre;
      assert.equal(domainSeparator(account), vector.expected.domainSeparator, vector.id);
      assert.equal(eip712TypedDigest(account, digest), vector.expected.value, vector.id);
      const reference = keccak(
        raw(keccakText("EIP712Domain(string name,string version,address verifyingContract)")),
        raw(keccakText("Glaux")),
        raw(keccakText("1")),
        addressWord(account),
      );
      assert.equal(reference, vector.expected.domainSeparator, vector.id);
      assert.equal(referenceTypedDigest(reference, digest), vector.expected.value, vector.id);
    }
  });

  it("builds GlauxBirth on the struct hashes of digest.birth", () => {
    for (const vector of BIRTH) {
      const p = vector.pre;
      const message = { config: p.c, index: Number(p.index), subject: p.subject };
      checkPayload(p.account, { primaryType: "GlauxBirth", message }, vector.id, vector.expected.structHash);
    }
  });

  it("builds GlauxConfig, GlauxConfigVote and GlauxReserveConfigVote on digest.config", () => {
    CONFIG.forEach((vector, position) => {
      const p = vector.pre;
      const seat = seatOf(vector, position);
      const op = Number(p.op);
      const message = {
        updateNonce: Number(p.updateNonce),
        op,
        index: Number(p.index),
        subject: p.subject,
        newSalt: p.newSalt,
      };
      if (op === 1 || op === 2) {
        checkPayload(p.account, { primaryType: "GlauxConfig", message }, vector.id, vector.expected.structHash);
      } else {
        assert.throws(() => buildEip712TypedData(p.account, { primaryType: "GlauxConfig", message }), SignerError);
        assert.throws(() => eip712StructHash({ primaryType: "GlauxConfig", message }), SignerError);
      }
      const vote = { ...message, ...seat };
      if (op !== 4 && op !== 5) {
        checkPayload(p.account, { primaryType: "GlauxConfigVote", message: vote }, vector.id);
        assert.equal(
          eip712StructHash({ primaryType: "GlauxConfigVote", message: vote }),
          keccak(
            raw(TYPEHASHES.CONFIG_VOTE_TYPEHASH),
            uintWord(p.updateNonce),
            uintWord(p.op),
            uintWord(p.index),
            raw(p.subject),
            raw(p.newSalt),
            uintWord(seat.voterIndex),
            raw(seat.voterSlotHash),
          ),
          vector.id,
        );
      } else {
        const request: Eip712Request = { primaryType: "GlauxConfigVote", message: vote };
        assert.throws(() => buildEip712TypedData(p.account, request), SignerError, vector.id);
        assert.throws(() => eip712StructHash(request), SignerError, vector.id);
      }
      checkPayload(p.account, { primaryType: "GlauxModuleConfigVote", message: {
        updateNonce: Number(p.updateNonce), module: p.account, moduleCodeHash: p.subject,
        initPolicyHash: vector.expected.value, newSalt: p.newSalt, ...seat,
      } }, vector.id);
      const reserve = {
        updateNonce: Number(p.updateNonce),
        oldPqRoot: position % 2 === 0 ? ZERO_WORD : p.subject,
        newPqEpoch: 1 + position,
        newKeyIds: [p.subject, p.newSalt, ZERO_WORD, vector.expected.value],
        newSalt: p.newSalt,
        ...seat,
      };
      checkPayload(p.account, { primaryType: "GlauxReserveConfigVote", message: reserve }, vector.id);
    });
  });

  it("builds GlauxSpendVote, GlauxUserOpVote and GlauxMessageVote on their vectors", () => {
    SPEND.forEach((vector, position) => {
      const p = vector.pre;
      const message = {
        chainId: BigInt(p.chainId),
        nonce: BigInt(p.nonce),
        validUntil: BigInt(p.validUntil),
        callsHash: p.callsHash,
        ...seatOf(vector, position),
      };
      checkPayload(p.account, { primaryType: "GlauxSpendVote", message }, vector.id);
      const payload = buildEip712TypedData(p.account, { primaryType: "GlauxSpendVote", message });
      assert.equal(payload.message.chainId, BigInt(p.chainId).toString(10), vector.id);
      assert.equal(payload.message.callsHash, p.callsHash, vector.id);
    });
    USEROP.forEach((vector, position) => {
      const p = vector.pre;
      const message = { userOpHash: p.userOpHash, validUntil: BigInt(p.validUntil), ...seatOf(vector, position) };
      checkPayload(p.account, { primaryType: "GlauxUserOpVote", message }, vector.id);
    });
    MESSAGE.forEach((vector, position) => {
      const p = vector.pre;
      const message = {
        chainId: BigInt(p.chainId),
        hash: p.hash,
        validUntil: BigInt(p.validUntil),
        ...seatOf(vector, position),
      };
      checkPayload(p.account, { primaryType: "GlauxMessageVote", message }, vector.id);
    });
  });

  it("covers the eight readable structs and no other", () => {
    assert.deepEqual([...covered].sort(), Object.keys(typehashOf).sort());
    assert.deepEqual(Object.keys(sdk.EIP712_TYPES).sort(), Object.keys(typehashOf).sort());
    assert.equal(covered.size, 8);
  });

  it("refuses the retired GlauxAuthorize envelope and unknown structs", () => {
    for (const vector of AUTHORIZE) {
      const { account, digest } = vector.pre;
      const retired = { primaryType: "GlauxAuthorize", message: { digest } } as unknown as Eip712Request;
      const refused = (error: unknown): boolean => error instanceof SignerError && error.code === "SIGNER";
      assert.throws(() => buildEip712TypedData(account, retired), refused, vector.id);
      assert.throws(() => eip712StructHash(retired), refused, vector.id);
      assert.throws(() => eip712SigningDigest(account, retired), refused, vector.id);
      // What the retired envelope would have signed is not the typed digest of any readable struct of the vector.
      const blind = keccak(raw(keccakText("GlauxAuthorize(bytes32 digest)")), raw(digest));
      assert.notEqual(referenceTypedDigest(vector.expected.domainSeparator, blind), vector.expected.value, vector.id);
    }
    const account = AUTHORIZE[0]?.pre.account as Hex;
    for (const primaryType of ["GlauxSpend", "GlauxVote", "EIP712Domain", "toString", "", undefined]) {
      const request = { primaryType, message: {} } as unknown as Eip712Request;
      assert.throws(() => buildEip712TypedData(account, request), SignerError, String(primaryType));
    }
    assert.throws(() => buildEip712TypedData(account, null as unknown as Eip712Request), SignerError);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// WebAuthn.
// ---------------------------------------------------------------------------------------------------------------

describe("WebAuthn challenge and clientDataJSON", () => {
  const vectors = loadVectors("digest/digest-clientDataJson.json");

  it("encodes a digest as 43 base64url characters without padding", () => {
    assert.equal(CHALLENGE_LENGTH, 43);
    for (const vector of vectors) {
      const challenge = webAuthnChallengeBase64Url(vector.pre.digest);
      assert.equal(challenge.length, 43, vector.id);
      assert.match(challenge, /^[A-Za-z0-9_-]{43}$/, vector.id);
      assert.equal(challenge, raw(vector.pre.digest).toString("base64url"), vector.id);
    }
    assert.equal(webAuthnChallengeBase64Url(ZERO_WORD), "A".repeat(43));
    assert.equal(webAuthnChallengeBase64Url(`0x${"ff".repeat(32)}`), `${"_".repeat(42)}8`);
  });

  it("matches digest.clientDataJson", () => {
    for (const vector of vectors) {
      const json = buildWebAuthnClientDataJson(vector.pre.digest, vector.pre.fields);
      assert.equal(bytesToHex(json), vector.expected.value, vector.id);
      assert.equal(json.length, 82 + raw(vector.pre.fields).length, vector.id);
    }
    const origin = Buffer.from('"origin":"https://example.invalid"', "utf8");
    const parsed = JSON.parse(Buffer.from(buildWebAuthnClientDataJson(ZERO_WORD, origin)).toString("utf8"));
    assert.deepEqual(parsed, { type: "webauthn.get", challenge: "A".repeat(43), origin: "https://example.invalid" });
  });

  it("refuses fields above the bound and malformed digests", () => {
    assert.equal(CF_LEN_MAX, 1966);
    assert.equal(buildWebAuthnClientDataJson(ZERO_WORD, new Uint8Array(CF_LEN_MAX)).length, 2048);
    assert.throws(() => buildWebAuthnClientDataJson(ZERO_WORD, new Uint8Array(CF_LEN_MAX + 1)), CodecError);
    assert.throws(() => webAuthnChallengeBase64Url("0x00"), CodecError);
    assert.throws(() => webAuthnChallengeBase64Url(new Uint8Array(33)), CodecError);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Refusals.
// ---------------------------------------------------------------------------------------------------------------

describe("refusals", () => {
  const account: Address = "0x00000000000000000000000000000000000000aa";
  const wordA = `0x${"11".repeat(32)}` as Hex32;
  const wordB = `0x${"22".repeat(32)}` as Hex32;

  it("refuses module code that is empty or an EIP-7702 delegation designator", () => {
    const designator = `0xef0100${"ab".repeat(20)}` as Hex;
    const refused = (error: unknown): boolean => error instanceof CommitmentError && error.code === "COMMITMENT";
    assert.throws(() => checkModuleCode(designator), refused);
    assert.throws(() => checkModuleCode(raw(designator)), refused);
    assert.throws(() => checkModuleCode("0xef0100"), refused);
    assert.throws(() => checkModuleCode(`0xef0100${"00".repeat(64)}`), refused);
    assert.throws(() => checkModuleCode("0x"), refused);
    assert.throws(() => checkModuleCode(new Uint8Array(0)), refused);
    assert.equal(checkModuleCode("0xef0101"), keccak(raw("0xef0101")));
    assert.throws(() => checkModuleCode("0xef01"), refused);
    assert.equal(checkModuleCode("0xef"), keccak(raw("0xef")));
    assert.equal(checkModuleCode("0x6000"), keccak(raw("0x6000")));
  });

  it("refuses malformed hex and wrong lengths", () => {
    const malformed: readonly unknown[] = [
      wordA.toUpperCase(),
      `0X${"11".repeat(32)}`,
      "11".repeat(32),
      `0x${"11".repeat(31)}1`,
      `0x${"1g".repeat(32)}`,
      `0x${"11".repeat(31)}`,
      `0x${"11".repeat(33)}`,
      "",
      "0x",
      17,
      null,
      undefined,
      [0x11],
    ];
    for (const value of malformed) {
      const label = String(value);
      assert.throws(() => hexToBytes(value, "value", 32), CodecError, label);
      assert.throws(() => wrap(account, value as never), CodecError, label);
      assert.throws(() => spendStructHash(1, 0, 0, value as never), CodecError, label);
      assert.throws(() => birthDigest(account, value as never, 0, wordA), CodecError, label);
      assert.throws(() => domainSeparator(value as never), CodecError, label);
      assert.throws(() => initHash(value as never), CodecError, label);
      assert.throws(() => create2Address(value as never, wordA), CodecError, label);
    }
    assert.throws(() => wrap(wordA, wordA), CodecError);
    assert.throws(() => wrap(`0x${"AA".repeat(20)}`, wordA), CodecError);
    assert.throws(() => wrap(new Uint8Array(19), wordA), CodecError);
    assert.throws(() => slotHash(3, wordA), CodecError);
    assert.throws(() => slotHash(1, account), CodecError);
    assert.throws(() => slotHash(5, account), CommitmentError);
    assert.throws(() => migraStructHash(wordA, wordA, wordB, ZERO_WORD), CodecError);
    assert.throws(() => cloneInitCode(wordA), CodecError);
  });

  it("refuses integers out of range for their encoded width", () => {
    assert.throws(() => spendStructHash(1, 1n << 64n, 0, wordA), CodecError);
    assert.throws(() => spendStructHash(1, 0, 1n << 40n, wordA), CodecError);
    assert.throws(() => spendStructHash(1n << 256n, 0, 0, wordA), CodecError);
    assert.throws(() => spendStructHash(-1, 0, 0, wordA), CodecError);
    assert.throws(() => spendStructHash(1.5, 0, 0, wordA), CodecError);
    assert.throws(() => spendStructHash("1" as never, 0, 0, wordA), CodecError);
    assert.throws(() => configStructHash(1 << 16, 1, 0, wordA, wordB), CodecError);
    assert.throws(() => configStructHash(0, 256, 0, wordA, wordB), CodecError);
    assert.throws(() => birthStructHash(wordA, 256, wordB), CodecError);
    assert.throws(() => voteDigest(account, wordA, 256, wordB), CodecError);
    assert.throws(() => pqmoduleStructHash(wordA, 1n << 32n, account, wordB, ZERO_WORD), CodecError);
    assert.throws(() => callHash({ to: account, value: 0, minCallGas: 1n << 32n, data: "0x" }), CodecError);
    for (const badWidth of [0, -1, 1.5, NaN, Infinity]) {
      assert.throws(() => toUint(0, badWidth, "x"), CodecError);
      assert.throws(() => uintToBytes(0, badWidth, "x"), CodecError);
    }
    for (const badObj of [null, undefined, []] as const) {
      assert.throws(() => ballotVoteStructHash(badObj as never, 0, wordA), CodecError);
      assert.throws(() => voterSigningHash(badObj as never, 1, 0, wordA), CodecError);
      assert.throws(() => callHash(badObj as never), CodecError);
    }
    assert.throws(() => decodeStateWord("0x01" as Hex), CodecError);
    assert.throws(() => decodeStateWord(new Uint8Array(31)), CodecError);
    assert.equal(spendStructHash(1, (1n << 64n) - 1n, (1n << 40n) - 1n, wordA).length, 66);
  });

  it("refuses a PQ vector whose epoch and fingerprints disagree", () => {
    const zeros: readonly Hex32[] = [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD];
    const ids: readonly Hex32[] = [wordA, ZERO_WORD, ZERO_WORD, ZERO_WORD];
    const refused = (error: unknown): boolean => error instanceof CommitmentError && error.code === "COMMITMENT";
    assert.throws(() => checkPqVector(0, ids), refused);
    assert.throws(() => checkPqVector(0n, [ZERO_WORD, ZERO_WORD, ZERO_WORD, wordB]), refused);
    assert.throws(() => checkPqVector(1, zeros), refused);
    assert.doesNotThrow(() => checkPqVector(0, zeros));
    assert.doesNotThrow(() => checkPqVector(1, ids));
    assert.equal(pqRoot(0, zeros), ZERO_WORD);
    assert.throws(() => checkPqVector(0, ids.slice(0, 3)), CommitmentError);
    assert.throws(() => checkPqVector(1n << 32n, ids), CodecError);

    const seat = { voterIndex: 0, voterSlotHash: wordB };
    const message = { updateNonce: 0, oldPqRoot: ZERO_WORD, newPqEpoch: 0, newKeyIds: ids, newSalt: wordB, ...seat };
    const request: Eip712Request = { primaryType: "GlauxReserveConfigVote", message };
    assert.throws(() => buildEip712TypedData(account, request), refused);
    assert.throws(() => eip712StructHash(request), refused);
    assert.throws(() => reserveConfigBallot(account, 0, ZERO_WORD, 0, ids, wordB), refused);
    assert.throws(() => reserveConfigBallot(account, 0, ZERO_WORD, 1, zeros, wordB), refused);
    assert.throws(() => reserveConfigBallot(account, 0, ZERO_WORD, 0, zeros, wordB), refused);
    const dupIds: readonly Hex32[] = [wordA, ZERO_WORD, wordA, ZERO_WORD];
    assert.throws(() => reserveConfigBallot(account, 0, ZERO_WORD, 1, dupIds, wordB), refused);
    const zeroEpochVote: Eip712Request = {
      primaryType: "GlauxReserveConfigVote",
      message: { updateNonce: 0, oldPqRoot: ZERO_WORD, newPqEpoch: 0, newKeyIds: zeros, newSalt: wordB, ...seat },
    };
    const dupVote: Eip712Request = {
      primaryType: "GlauxReserveConfigVote",
      message: { updateNonce: 0, oldPqRoot: ZERO_WORD, newPqEpoch: 1, newKeyIds: dupIds, newSalt: wordB, ...seat },
    };
    assert.throws(() => buildEip712TypedData(account, zeroEpochVote), refused);
    assert.throws(() => buildEip712TypedData(account, dupVote), refused);
    assert.throws(() => eip712StructHash(zeroEpochVote), refused);
    assert.throws(() => eip712StructHash(dupVote), refused);
    assert.doesNotThrow(() => buildEip712TypedData(account, { ...request, message: { ...message, newPqEpoch: 1 } }));
  });
});
