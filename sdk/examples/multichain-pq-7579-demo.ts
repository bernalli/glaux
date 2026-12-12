// SPDX-License-Identifier: MIT

/**
 * From sdk/, run node --import tsx examples/multichain-pq-7579-demo.ts --offline.
 * Live mode uses two disposable Osaka nodes. Supply a materialized core manifest
 * (--manifest), Foundry artifacts (GLAUX_OUT_DIR, GLAUX_COMPACT_OUT_DIR),
 * and the executable
 * public-vector signer (GLAUX_FALCON_SIGNER). Paths may be absolute or relative
 * to the working directory. All keys in this example are public test fixtures.
 */
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { mkdtempSync, rmdirSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { setTimeout as delay } from "node:timers/promises";
import { keccak_256 } from "@noble/hashes/sha3";
import { shake256 } from "@noble/hashes/sha3";
import * as g from "../src/index.js";
import { verifyAddressClaim } from "../src/verifyAddress.js";
import type { Address, Hex, Hex32, PackedUserOperation } from "../src/index.js";

const CHAINS = [31337, 31338] as const;
const START = 1_800_000_000;
const UNTIL = BigInt(START + 7 * 86400);
const RELAYER: Address = "0x0000000000000000000000000000000000001234";
const OTHER: Address = "0x0000000000000000000000000000000000005678";
const RECIPIENT: Address = "0x000000000000000000000000000000000000abcd";
const FALCON_HASH = "0x22ddfdd076bdecfd8d811368405c0b3d8d53cf5d346de3fb3889fee36d8ceafb";
const EP_HASH = "0x8db5ff695839d655407cc8490bb7a5d82337a86a6b39c3f0258aa6c3b582fc58";
const VERIFIER_GAS = 1_100_000;
const ENTRY_EVENT = g.TOPIC_USER_OPERATION_EVENT;
const OP_TUPLE = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)";
const packed = (...values: readonly Hex[]): Hex => g.bytesToHex(g.concatBytes(...values.map(v => g.hexToBytes(v))));
const number = (v: bigint | number, len = 32): Hex => g.bytesToHex(g.uintToBytes(v, len));
const word = (v: Hex | bigint | number): Hex => number(BigInt(v));
const hash = (v: Hex): Hex32 => g.bytesToHex(keccak_256(g.hexToBytes(v)));
const id = (v: string): Hex32 => g.bytesToHex(keccak_256(g.utf8ToBytes(v)));
const selector = (v: string): Hex => id(v).slice(0, 10) as Hex;
const size = (v: Hex): number => (v.length - 2) / 2;
const quantity = (v: bigint): Hex => `0x${v.toString(16)}`;
const calls = [{ to: RECIPIENT, value: 1n, minCallGas: 30000, data: "0x" as Hex }];
const batch = () => g.bytesToHex(g.encodeCalls(calls));
const zeroModule = { initialModule: g.ZERO_ADDRESS, initialModuleCodeHash: g.ZERO_WORD, initPolicyHash: g.ZERO_WORD };

class EnvironmentError extends Error {}
function setting(name: string): string {
  const value = process.env[name];
  if (!value) throw new EnvironmentError(`missing ${name}`);
  return resolve(value);
}
async function document(path: string) {
  try { return JSON.parse(await readFile(path, "utf8")); }
  catch { throw new EnvironmentError(`missing or invalid JSON: ${path}`); }
}
function tail(v: Hex): Hex {
  const n = size(v);
  return packed(word(n), v, g.bytesToHex(new Uint8Array((32 - n % 32) % 32)));
}
// Each ordinary item is static (one or more ABI words). Objects carry dynamic tails.
function abi(...items: readonly (Hex | { dynamic: Hex })[]): Hex {
  let offset = items.reduce((n, item) => n + (typeof item === "string" ? size(item) : 32), 0);
  const tails: Hex[] = [];
  const head = items.map(item => {
    if (typeof item === "string") return item;
    tails.push(item.dynamic);
    const start = offset;
    offset += size(item.dynamic);
    return word(start);
  });
  return packed(...head, ...tails);
}
function entryBytes(c: Hex, birth: Hex, call: Hex): Hex {
  return packed(c, number(size(birth), 2), birth, call);
}
type Triple = typeof zeroModule;
function fixtureKey(seed: Hex, label: string, length: number) {
  return shake256(g.concatBytes(g.utf8ToBytes("glaux.local-demo/" + label), g.hexToBytes(seed)), { dkLen: length });
}
async function accounts(seed: Hex, impl: Address, module: Triple) {
  const slh = [0, 1, 2].map(i => {
    const { sk } = g.slhKeygen(fixtureKey(seed, "slh/" + i, 48));
    return new g.LocalSlhSigner(sk, { deterministic: true, verifySecretKey: false });
  });
  const signers = [new g.P256RawSigner(fixtureKey(seed, "A", 32)), new g.WebAuthnP256Signer(fixtureKey(seed, "B", 32)),
    new g.Secp256k1Eip712Signer(fixtureKey(seed, "C", 32))] as const;
  const keyIds = [...slh.map(s => s.keyId), g.ZERO_WORD];
  const pq = { pqEpoch: 1, keyIds };
  const root = g.pqRoot(1, keyIds);
  const opening = { n: 3, ...pq, salt: g.ZERO_WORD, slotHashes: signers.map(s => s.slotHash) };
  const nativeOpening = { ...opening, n: 0 as const, slotHashes: [] as Hex[], ...module };
  const commitment = g.hashOpeningCommitment(opening);
  const nativeCommitment = g.computePqBirthCommitment(nativeOpening);
  const cloneHash = g.initHash(impl);
  const hybrid = g.create2Address(commitment, cloneHash);
  const native = g.create2Address(nativeCommitment, cloneHash);
  const birthPq = (account: Address, c: Hex) => Promise.all(slh.map((s, i) => s.signPqLeg(i, g.birthpqDigest(account, c, i, s.keyId))));
  const curveProofs = await Promise.all(signers.map(async (s, index) => {
    const message = { config: commitment, index, subject: s.slotHash };
    const digest = g.birthStructHash(commitment, index, s.slotHash);
    return { key: { kind: s.kind, key: s.key }, sig: await s.signProof(hybrid, digest, { primaryType: "GlauxBirth", message }) };
  }));
  const hybridWire = g.bytesToHex(g.encodeBirthSegment({ opening, curveProofs, pqProofs: await birthPq(hybrid, commitment) }));
  const nativeWire = g.bytesToHex(g.encodePqBirthSegment({ opening: nativeOpening, curveProofs: [], pqProofs: await birthPq(native, nativeCommitment) }));
  for (const [address, birthSegment, c] of [[hybrid, hybridWire, commitment], [native, nativeWire, nativeCommitment]] as const) {
    const claim = { schema: "glaux.address-claim.v1", address, birthSegment, commitment: c,
      deployment: { accountImpl: impl, initHash: cloneHash, deployer: g.NICK },
      expect: { pqPublicKeys: slh.map(s => s.pk) } };
    const expected = address === native ? module : zeroModule;
    const checked = verifyAddressClaim(claim, { accountImpl: impl, deployer: g.NICK, address,
      expect: { ...expected, pqPublicKeys: slh.map(s => s.pk), curveKeys: address === hybrid ? curveProofs.map(proof => proof.key) : [] } });
    assert.equal(checked.status, "VERIFIED");
    assert.equal(checked.proofs_checked, address === native ? 3 : 6);
    assert.deepEqual(g.encodeBirthSegment(g.decodeBirthSegment(birthSegment)), g.hexToBytes(birthSegment));
  }
  return { signers, slh, pq, root, opening, commitment, nativeCommitment, hybrid, native, hybridWire, nativeWire };
}
type Accounts = Awaited<ReturnType<typeof accounts>>;
export async function offline(seed: Hex) {
  const a = await accounts(seed, g.TESTNET_CANDIDATE_K1_MANIFEST.addresses.I, zeroModule);
  return { mode: "offline", proofMode: "all", hybrid: a.hybrid, native: a.native,
    hybridBytes: size(a.hybridWire), nativeBytes: size(a.nativeWire), hybridProofs: 6, nativeProofs: 3,
    chainIds: CHAINS, chainBoundSpends: CHAINS.map(chain => g.spendDigest(a.hybrid, chain, 0, UNTIL, g.callsHash(calls))),
    livePillars: 0 };
}

interface Receipt {
  status: Hex; contractAddress: Address | null; transactionHash: Hex; blockNumber: Hex; gasUsed: Hex;
  logs: { address: Address; topics: Hex[]; data: Hex }[];
}
interface Frame { type: string; to?: Address; from: Address; input: Hex; output?: Hex; error?: string; gasUsed: Hex; calls?: Frame[] }
function frames(frame: Frame): Frame[] { return [frame, ...(frame.calls ?? []).flatMap(frames)]; }
class RpcError extends Error {
  constructor(readonly method: string, readonly reason: string, readonly data: unknown) { super(method + ": " + reason); }
}
class Chain {
  constructor(readonly id: number, readonly port: number) {}
  async rpc<T>(method: string, params: readonly unknown[]): Promise<T> {
    const response = await fetch("http://127.0.0.1:" + this.port, { method: "POST", redirect: "error",
      headers: { "content-type": "application/json" }, signal: AbortSignal.timeout(30000),
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    if (!response.ok) throw new EnvironmentError("Anvil HTTP " + response.status);
    const body = await response.json() as { result: T; error?: { message: string; data?: unknown } };
    if (body.error) throw new RpcError(method, body.error.message, body.error.data);
    assert.ok(Object.hasOwn(body, "result"), method + " missing result");
    return body.result;
  }
  code(address: Address) { return this.rpc<Hex>("eth_getCode", [address, "latest"]); }
  balance(address: Address) { return this.rpc<Hex>("eth_getBalance", [address, "latest"]).then(BigInt); }
  storage(address: Address, slot: Hex, block = "latest") {
    return this.rpc<Hex>("eth_getStorageAt", [address, slot, block]).then(BigInt);
  }
  call(to: Address, data: Hex, from = RELAYER) {
    return this.rpc<Hex>("eth_call", [{ from, to, data, gas: "0x1000000" }, "latest"]);
  }
  async send(to: Address | null, data: Hex, opts: { value?: bigint; from?: Address; revert?: boolean } = {}) {
    const from = opts.from ?? RELAYER;
    const tx = await this.rpc<Hex>("eth_sendTransaction", [{ from, ...(to ? { to } : {}),
      data, value: quantity(opts.value ?? 0n), gas: "0x1000000" }]);
    for (let i = 0; i < 80; i++) {
      const receipt = await this.rpc<Receipt | null>("eth_getTransactionReceipt", [tx]);
      if (receipt) {
        assert.equal(BigInt(receipt.status), opts.revert ? 0n : 1n, "transaction status for " + tx);
        return receipt;
      }
      await delay(50);
    }
    throw new EnvironmentError("receipt timed out for " + tx);
  }
  trace(receipt: Receipt) {
    return this.rpc<Frame>("debug_traceTransaction", [receipt.transactionHash, { tracer: "callTracer" }]);
  }
}
function nodeProcess(chainId: number) {
  // The child retains its kernel-assigned port from bind() through shutdown.
  const child = spawn("anvil", ["--host", "127.0.0.1", "--port", "0", "--hardfork", "osaka",
    "--accounts", "0", "--chain-id", String(chainId), "--timestamp", String(START), "--steps-tracing"],
    { stdio: ["ignore", "pipe", "pipe"] });
  const closed = new Promise<void>(resolve => child.once("close", () => resolve()));
  const listening = new Promise<number>((resolve, reject) => {
    const timer = setTimeout(() => reject(new EnvironmentError("Anvil startup timed out")), 15000);
    let output = "";
    const read = (part: Buffer) => {
      output = (output + part.toString("utf8")).slice(-4096);
      const match = /Listening on (?:http:\/\/)?127\.0\.0\.1:(\d+)\r?\n/i.exec(output);
      if (match) { clearTimeout(timer); resolve(Number(match[1])); }
    };
    child.stdout.on("data", read);
    child.stderr.on("data", read);
    child.once("error", () => { clearTimeout(timer); reject(new EnvironmentError("could not start anvil")); });
    child.once("close", () => { clearTimeout(timer); reject(new EnvironmentError("Anvil exited during startup")); });
  });
  return { ready: async () => {
    const chain = new Chain(chainId, await listening);
    assert.equal(BigInt(await chain.rpc<Hex>("eth_chainId", [])), BigInt(chainId));
    await chain.rpc("anvil_setBlockTimestampInterval", [1]);
    return chain;
  }, stop: async () => {
    child.kill("SIGTERM");
    const kill = setTimeout(() => child.kill("SIGKILL"), 1500);
    try { await closed; } finally { clearTimeout(kill); }
  }};
}
async function probe(chain: Chain) {
  const signer = new g.P256RawSigner(number(1));
  const digest = id("Glaux Osaka local precompile test");
  const sig = await signer.signDigest(digest);
  const target = "0x0000000000000000000000000000000000000100";
  assert.equal(await chain.call(target, packed(digest, sig.r, sig.s, signer.key)), word(1), "P-256 valid probe");
  const rejected = await chain.call(target, packed(g.ZERO_WORD, sig.r, sig.s, signer.key));
  assert.ok(rejected === "0x" || rejected === word(0), "P-256 invalid probe");
}
async function setupRuntime(name: "NICK_RUNTIME" | "ENTRYPOINT_V07_RUNTIME"): Promise<Hex> {
  const fixtures = new URL("../../test/base/ChainCode.sol", import.meta.url);
  const source = await readFile(fixtures, "utf8");
  const pattern = new RegExp("bytes internal constant " + name + '\\s*=\\s*hex"([a-f0-9]+)";');
  const match = pattern.exec(source);
  if (!match) throw new EnvironmentError("missing pinned setup runtime " + name);
  return g.toHex("0x" + match[1], name);
}
async function bytecode(root: string, contract: string, source = contract) {
  const artifact = await document(resolve(root, source + ".sol", contract + ".json"));
  return g.toHex(artifact.bytecode?.object, contract + " creation code");
}
async function setup(chain: Chain, raw: { steps: { calldata: Hex }[] }, manifest: g.DeploymentManifest,
  epRuntime: Hex, artifacts: { token: Hex; registry: Hex; verifier: Hex; compact: Hex; adapter: Hex; validator: Hex }) {
  for (const address of [RELAYER, OTHER]) {
    await chain.rpc("anvil_setBalance", [address, quantity(10n ** 23n)]);
    await chain.rpc("anvil_impersonateAccount", [address]);
  }
  await probe(chain);
  if (await chain.code(g.NICK) === "0x") await chain.rpc("anvil_setCode", [g.NICK, await setupRuntime("NICK_RUNTIME")]);
  assert.equal(hash(await chain.code(g.NICK)), "0x2fa86add0aed31f33a762c9d88e807c475bd51d0f52bd0955754b2608f7e4989", "NICK runtime");
  for (const [i, node] of manifest.nick_dag.nodes.entries()) {
    const data = raw.steps[i]?.calldata;
    if (!data) throw new EnvironmentError("materialized manifest requires creation calldata for " + node.contract);
    await chain.send(g.NICK, data);
    assert.equal(hash(await chain.code(node.address)), node.runtime_codehash, node.contract + " runtime_codehash");
  }
  // The test fixture contains the immutable-bearing deployed v0.7 runtime.
  // This scenario uses accounts already created through GlauxEntry (empty initCode).
  assert.equal(hash(epRuntime), EP_HASH, "deployed EntryPoint v0.7 runtime");
  await chain.rpc("anvil_setCode", [g.ENTRYPOINT, epRuntime]);
  assert.equal(hash(await chain.code(g.ENTRYPOINT)), EP_HASH);
  const deploy = async (data: Hex) => {
    const r = await chain.send(null, data);
    assert.ok(r.contractAddress);
    return g.toHex(r.contractAddress.toLowerCase(), "contractAddress", 20);
  };
  const registry = await deploy(artifacts.registry);
  const verifier = await deploy(artifacts.verifier);
  assert.equal(hash(await chain.code(verifier)), FALCON_HASH, "suite 2 verifier runtime");
  const compact = await deploy(packed(artifacts.compact, word(registry)));
  const adapter = await deploy(packed(artifacts.adapter, word(manifest.addresses.C)));
  const validator = await deploy(packed(artifacts.validator, word(verifier), FALCON_HASH));
  const validatorHash = hash(await chain.code(validator));
  const token = await deploy(artifacts.token);
  return { token, registry, verifier, compact, adapter, validator, validatorHash, compactHash: hash(await chain.code(compact)), adapterHash: hash(await chain.code(adapter)) };
}
type Setup = Awaited<ReturnType<typeof setup>>;
interface FalconRow { seat: number; suite: number; digest32: Hex; hNtt1024: Hex; sig666: Hex }
function falcon(requests: readonly { seat: number; digest32: Hex }[]): FalconRow[] {
  const signer = setting("GLAUX_FALCON_SIGNER");
  // The reference CLI takes a filename. Only public digests and seat indices are written.
  const dir = mkdtempSync(resolve(tmpdir(), "glaux-demo-"));
  const file = resolve(dir, "requests.json");
  let output: string;
  try {
    writeFileSync(file, JSON.stringify(requests.map(r => ({ ...r, suite: 2 }))));
    const python = signer.endsWith(".py");
    const proc = spawnSync(python ? "python3" : signer, [...(python ? [signer] : []), "--sign", file],
      { encoding: "utf8", timeout: 90000, maxBuffer: 8 << 20 });
    if (proc.error || proc.status !== 0) throw new EnvironmentError("Falcon public fixture signer failed or timed out");
    output = proc.stdout;
  } finally {
    try { unlinkSync(file); } finally { rmdirSync(dir); }
  }
  const rows = JSON.parse(output).vectors as FalconRow[];
  assert.equal(rows.length, requests.length);
  for (const [i, row] of rows.entries()) {
    assert.equal(row.suite, 2);
    assert.equal(row.seat, requests[i]!.seat);
    assert.equal(row.digest32, requests[i]!.digest32);
    g.toHex(row.hNtt1024, "NTT public key", 1024);
    g.toHex(row.sig666, "Falcon signature", 666);
  }
  return rows;
}
function compactPolicy(s: Setup) {
  const seats = falcon([0, 1, 2].map(seat => ({ seat, digest32: g.ZERO_WORD }))).map(v => v.hNtt1024);
  const blob = packed("0x000400040004000000", ...seats);
  const fields = { verifier: s.verifier, verifierCodeHash: FALCON_HASH as Hex, suiteId: 2, keysHash: hash(blob),
    verifierGas: VERIFIER_GAS, validAfter: 0, validUntil: UNTIL, domainTag: id("glaux.local-demo.compact") };
  const policyHash = g.computeCompactPolicyHash(fields);
  const tuple = packed(...[s.verifier, 2, VERIFIER_GAS, 0, UNTIL, FALCON_HASH as Hex, fields.keysHash, fields.domainTag].map(word));
  const enrollment = g.bytesToHex(g.encodeCompactEnrollment(fields, blob));
  assert.equal(enrollment, abi(tuple, { dynamic: tail(blob) }), "compact enrollment ABI");
  return { seats, policyHash, enrollment };
}
type Policy = ReturnType<typeof compactPolicy>;
const spendType = id("GlauxCompactSpendV1(bytes32 pqRoot,uint256 chainId,uint32 schemeEpoch,address scheme,bytes32 schemeCodeHash,bytes32 policyHash,uint64 nonce,uint40 validUntil,bytes32 callsHash,uint8 seatA,uint8 seatB,uint8 voterIndex)");
function compactSignature(policy: Policy, account: Address, type: Hex, fields: readonly (Hex | bigint | number)[]) {
  const rows = falcon([0, 1].map(seat => ({ seat,
    digest32: g.wrap(account, hash(packed(type, ...[...fields, 0, 1, seat].map(word)))) })));
  rows.forEach(row => assert.equal(row.hNtt1024, policy.seats[row.seat], "Falcon seat changed"));
  return packed(number(UNTIL, 5), "0x0001", rows[0]!.sig666, rows[1]!.sig666);
}
function compactFields(chain: Chain, a: Accounts, s: Setup, p: Policy, epoch: number) {
  return [a.root, chain.id, epoch, s.compact, s.compactHash, p.policyHash] as const;
}
function falconSpend(chain: Chain, a: Accounts, s: Setup, p: Policy, who: Address, epoch: number, nonce: bigint, enroll: boolean) {
  const sig = compactSignature(p, who, spendType, [...compactFields(chain, a, s, p, epoch), nonce, UNTIL, g.callsHash(calls)]);
  const prefix = enroll ? packed(g.COMPACT_V2_SELECTORS.SEL_ENROLL_AND_SPEND, number(size(p.enrollment), 2), p.enrollment)
    : g.COMPACT_V2_SELECTORS.SEL_COMPACT_SPEND;
  return packed(prefix, sig, batch());
}
function handleOps(op: PackedUserOperation) {
  const tuple = abi(word(op.sender), word(op.nonce), { dynamic: tail(op.initCode) }, { dynamic: tail(op.callData) },
    op.accountGasLimits, word(op.preVerificationGas), op.gasFees, { dynamic: tail(op.paymasterAndData) }, { dynamic: tail(op.signature) });
  return packed(selector("handleOps(" + OP_TUPLE + "[],address)"),
    abi({ dynamic: packed(word(1), word(32), tuple) }, word(RELAYER)));
}

function sessionPlan(s: Setup, p: Policy, salt: Hex) {
  const sessionId = id("glaux.local-demo.session");
  const permissions = packed(word(1), word(RECIPIENT), g.ZERO_WORD);
  const config = abi(sessionId, { dynamic: tail(p.seats[0]!) }, word(UNTIL), word(10n ** 18n), word(2n * 10n ** 18n),
    word(g.ZERO_ADDRESS), { dynamic: permissions });
  const initData = abi({ dynamic: packed(word(1), word(32), config) });
  const init = { typeId: 1, module: s.validator, codeHash: s.validatorHash, initData };
  const tuple = abi(word(1), word(s.validator), s.validatorHash, { dynamic: tail(initData) });
  const bootstrap = packed(selector("bootstrapModules(bytes32,(uint256,address,bytes32,bytes)[])"),
    abi(salt, { dynamic: packed(word(1), word(32), tuple) }));
  return { sessionId, bootstrap, policyHash: g.compute7579BootstrapPolicyHash(salt, [init]) };
}
function sessionOp(chain: Chain, account: Address, s: Setup, p: Policy, nonce: bigint,
  plan: ReturnType<typeof sessionPlan>, epoch: number) {
  const ns = g.compute7579Namespace(false, epoch, plan.policyHash);
  const callData = packed(selector("execute(bytes32,bytes)"), abi(g.ZERO_WORD, { dynamic: tail(packed(RECIPIENT, word(1))) }));
  const op: PackedUserOperation = { sender: account, nonce, initCode: "0x", callData, signature: "0x",
    accountGasLimits: g.packAccountGasLimits(3_000_000, 500_000), gasFees: g.packGasFees(0, 0), preVerificationGas: 70000n, paymasterAndData: "0x" };
  const opHash = g.computeUserOpHash(op, chain.id);
  const tag = g.bytesToHex(g.utf8ToBytes("erc7579.glaux.falcon-session.v1"));
  const digest = hash(abi({ dynamic: tail(tag) }, word(chain.id), word(account), word(s.validator), ns, word(1), plan.sessionId, opHash));
  const [signature] = falcon([{ seat: 0, digest32: digest }]);
  assert.equal(signature!.hNtt1024, p.seats[0]);
  return { ...op, signature: packed(s.validator, ns, number(1, 8), plan.sessionId, signature!.sig666) };
}
type Row = { step: string; chain: number; tx: string; calldataBytes: number; receipt: number };
function row(rows: Row[], step: string, chain: Chain, data: Hex, r: Receipt) {
  rows.push({ step, chain: chain.id, tx: r.transactionHash, calldataBytes: size(data), receipt: Number(BigInt(r.gasUsed)) });
}
function eventCount(r: Receipt, address: Address, topic: Hex): number {
  return r.logs.filter(l => l.address.toLowerCase() === address && l.topics[0] === topic).length;
}
function asCurve(s: g.CurveSigner) { return { kind: s.kind, key: s.key }; }
function curveState(a: Accounts, second: g.CurveSigner, salt: Hex) {
  const slotHashes = [a.signers[0].slotHash, second.slotHash, a.signers[2].slotHash];
  return g.buildCurveOpening({ n: 3, slotHashes, pqRoot: a.root, salt }, 0, asCurve(a.signers[0]), 1, asCurve(second));
}
async function votes(a: Accounts, second: g.CurveSigner, salt: Hex, ballot: g.Ballot) {
  return { opening: curveState(a, second, salt), sig0: await a.signers[0].signVote(ballot, 0, a.signers[0].slotHash),
    sig1: await second.signVote(ballot, 1, second.slotHash) };
}
async function curveSpend(chain: Chain, a: Accounts, second: g.CurveSigner, salt: Hex, nonce: number) {
  const ballot = g.spendBallot(a.hybrid, chain.id, nonce, UNTIL, g.callsHash(calls));
  return { ...await votes(a, second, salt, ballot), validUntil: UNTIL, calls };
}
async function pair(a: Accounts, digest: Hex) {
  return { a: await a.slh[0]!.signPqLeg(0, digest), b: await a.slh[1]!.signPqLeg(1, digest) };
}
async function change(a: Accounts, second: g.CurveSigner, oldSalt: Hex, updateNonce: number, triple: g.ModuleFields) {
  const newSalt = id("glaux.local-demo.config." + updateNonce);
  const quorum = await votes(a, second, oldSalt, g.moduleConfigBallot(a.hybrid, updateNonce, triple, newSalt));
  const wire = g.bytesToHex(g.encodeConfigCalldata({ block: { ...quorum, ...triple, op: g.OP_SET_MODULE,
    index: 0, pqRoot: a.root, oldSalt, newSalt } }));
  return { wire, newSalt };
}
async function epNonce(chain: Chain, account: Address) {
  const query = packed(selector("getNonce(address,uint192)"), word(account), word(0));
  return BigInt(await chain.call(g.ENTRYPOINT, query));
}
async function simulationPass(chain: Chain, data: Hex) {
  await chain.call(g.ENTRYPOINT, data);
  const trace = await chain.rpc<Frame>("debug_traceCall", [{ from: RELAYER, to: g.ENTRYPOINT, data, gas: "0x1000000" },
    "latest", { tracer: "callTracer" }]);
  assert.ok(frames(trace).some(f => f.type === "CALL" && f.to?.toLowerCase() === RECIPIENT && !f.error),
    "fresh UserOperation must reach the intended execution target");
}
function isRevert(error: unknown, signature: string) {
  return error instanceof RpcError && typeof error.data === "string" && error.data.toLowerCase().startsWith(selector(signature));
}
async function signatureRejected(chain: Chain, data: Hex) {
  await assert.rejects(() => chain.call(g.ENTRYPOINT, data), (e: unknown) => {
    if (!isRevert(e, "FailedOp(uint256,string)") || !(e instanceof RpcError)) return false;
    return Buffer.from(String(e.data).slice(10), "hex").includes(Buffer.from("AA24 signature error"));
  });
}
function measuredGas(r: Receipt, trace: Frame, account: Address, s: Setup, op: PackedUserOperation) {
  const list = frames(trace);
  const findAccount = (prefix: Hex) => {
    const found = list.filter(f => f.type === "CALL" && f.to?.toLowerCase() === account && f.input.startsWith(prefix));
    assert.equal(found.length, 1, "unique account gas frame " + prefix);
    assert.ok(!found[0]!.error);
    return Number(BigInt(found[0]!.gasUsed));
  };
  const verifier = list.filter(f => f.type === "STATICCALL" && f.to?.toLowerCase() === s.verifier &&
    f.input.startsWith(selector("verify(bytes32,bytes,bytes)")));
  assert.equal(verifier.length, 1);
  assert.equal(verifier[0]!.output, word(1));
  const validation = findAccount(selector("validateUserOp(" + OP_TUPLE + ",bytes32,uint256)"));
  const execution = findAccount(selector("execute(bytes32,bytes)"));
  return { verifier: Number(BigInt(verifier[0]!.gasUsed)), validation, execution, receipt: Number(BigInt(r.gasUsed)),
    packedUserOperationBytes: size(handleOps(op)) - 4 - 128,
    accountValidationHeadroom: Number(g.unpackAccountGasLimits(op.accountGasLimits).verificationGasLimit) - validation };
}
async function sessionLane(chain: Chain, a: Accounts, second: g.CurveSigner, startSalt: Hex, s: Setup, p: Policy, rows: Row[]) {
  const first = sessionPlan(s, p, id("glaux.local-demo.bootstrap.1"));
  const active = { module: s.adapter, moduleCodeHash: s.adapterHash, initPolicyHash: first.policyHash };
  const enable = await change(a, second, startSalt, 2, active);
  await chain.send(a.hybrid, enable.wire);
  await chain.send(a.hybrid, first.bootstrap);
  const issued = sessionOp(chain, a.hybrid, s, p, await epNonce(chain, a.hybrid), first, 1);
  const included = handleOps(issued);
  const before = await chain.balance(RECIPIENT);
  const r = await chain.send(g.ENTRYPOINT, included);
  const event = r.logs.find(l => l.address.toLowerCase() === g.ENTRYPOINT && l.topics[0] === ENTRY_EVENT &&
    l.topics[1] === g.computeUserOpHash(issued, chain.id));
  assert.ok(event);
  assert.equal(BigInt("0x" + event.data.slice(66, 130)), 1n, "UserOperationEvent.success");
  assert.equal(await chain.balance(RECIPIENT), before + 1n);
  row(rows, "ERC-7579 session UserOperation", chain, included, r);
  const gas = measuredGas(r, await chain.trace(r), a.hybrid, s, issued);

  // The second signed operation is only used in eth_call/debug_traceCall.
  const nonce = await epNonce(chain, a.hybrid);
  assert.equal(nonce, issued.nonce + 1n);
  const pending = handleOps(sessionOp(chain, a.hybrid, s, p, nonce, first, 1));
  await simulationPass(chain, pending);
  const revoke = await change(a, second, enable.newSalt, 3,
    { module: g.ZERO_ADDRESS, moduleCodeHash: g.ZERO_WORD, initPolicyHash: g.ZERO_WORD });
  const receipt = await chain.send(a.hybrid, revoke.wire);
  row(rows, "revoke every session", chain, revoke.wire, receipt);
  assert.equal(await chain.storage(a.hybrid, g.MODULE_SLOT), 2n << 160n);
  const targets = frames(await chain.trace(receipt)).map(f => f.to?.toLowerCase());
  assert.ok(!targets.includes(s.adapter) && !targets.includes(s.validator), "revocation must avoid adapter and validator state");
  assert.equal(await epNonce(chain, a.hybrid), nonce);
  await signatureRejected(chain, pending);

  const next = sessionPlan(s, p, id("glaux.local-demo.bootstrap.2"));
  const reinstall = await change(a, second, revoke.newSalt, 4, { ...active, initPolicyHash: next.policyHash });
  await chain.send(a.hybrid, reinstall.wire);
  await chain.send(a.hybrid, next.bootstrap);
  await signatureRejected(chain, pending);
  assert.equal(await epNonce(chain, a.hybrid), nonce);
  const fresh = handleOps(sessionOp(chain, a.hybrid, s, p, nonce, next, 3));
  await simulationPass(chain, fresh);
  return { gas, pending: fresh, nonce };
}

async function preFund(chain: Chain, a: Accounts, s: Setup, rows: Row[]) {
  // Seed the token fixture on the relayer, then transfer through the ERC-20 interface.
  await chain.send(s.token, packed(selector("fixtureSetBalance(address,uint256)"), word(RELAYER), word(100)));
  for (const who of [a.hybrid, a.native]) {
    assert.equal(await chain.code(who), "0x");
    await chain.send(who, "0x", { value: 10n ** 18n });
    const data = packed(selector("transfer(address,uint256)"), word(who), word(25));
    row(rows, "counterfactual ERC-20 transfer", chain, data, await chain.send(s.token, data));
    assert.equal(await chain.balance(who), 10n ** 18n);
    assert.equal(await chain.call(s.token, packed(selector("balanceOf(address)"), word(who))), word(25));
    assert.equal(await chain.code(who), "0x");
  }
}
async function hybridLane(left: Chain, right: Chain, a: Accounts, s: Setup, p: Policy, manifest: g.DeploymentManifest, seed: Hex, rows: Row[]) {
  const entry = manifest.addresses.Entry;
  const second = a.signers[1];
  const initialSpend = g.bytesToHex(g.encodeSpendCalldata(await curveSpend(left, a, second, g.ZERO_WORD, 0)));
  const birthTx = entryBytes(a.commitment, a.hybridWire, initialSpend);
  const deployed = await left.send(entry, birthTx);
  row(rows, "hybrid deployment and spend", left, birthTx, deployed);
  assert.equal(await left.code(a.hybrid), g.bytesToHex(g.cloneRuntime(manifest.addresses.I)));
  assert.equal(eventCount(deployed, a.hybrid, g.TOPIC_DISCOVER), 3);
  assert.equal(await left.storage(a.hybrid, g.STATE_SLOT) & (g.ANCHORED | g.MODE_PQ), g.ANCHORED);
  assert.equal(await left.balance(RECIPIENT), 1n);
  const trusted = new Set([a.hybrid, ...Object.values(manifest.addresses)]);
  for (const f of frames(await left.trace(deployed))) {
    if (f.type === "DELEGATECALL") assert.ok(f.to && trusted.has(f.to.toLowerCase() as Address), "unexpected delegatecall");
  }

  const replacement = new g.WebAuthnP256Signer(fixtureKey(seed, "B2", 32));
  const rotatedSalt = id("glaux.local-demo.rotation");
  const ballot = g.configBallot(a.hybrid, 1, g.OP_REPLACE, 1, replacement.slotHash, rotatedSalt);
  const block = { op: g.OP_REPLACE, index: 1, ...await votes(a, second, g.ZERO_WORD, ballot), oldSalt: g.ZERO_WORD,
    newSalt: rotatedSalt, pqRoot: a.root, newKey: asCurve(replacement),
    newSig: await replacement.signProof(a.hybrid, g.configStructHash(1, g.OP_REPLACE, 1, replacement.slotHash, rotatedSalt)) } as const;
  const changeData = g.bytesToHex(g.encodeConfigCalldata({ block }));
  row(rows, "rotate B to B2", left, changeData, await left.send(a.hybrid, changeData));
  const published = await left.rpc<{ input: Hex }>("eth_getTransactionByHash", [deployed.transactionHash]);
  const recovered = g.decodeGlauxEntryCalldata(published.input);
  assert.ok(recovered.birth);
  const replay = g.bytesToHex(g.encodeUpdateAndSpendCalldata({ blocks: [block], spend: await curveSpend(right, a, replacement, rotatedSalt, 0) }));
  const replayTx = entryBytes(a.commitment, g.bytesToHex(g.encodeBirthSegment(recovered.birth)), replay);
  row(rows, "deploy, replay rotation and spend", right, replayTx, await right.send(entry, replayTx));
  assert.equal(await right.balance(RECIPIENT), 1n);
  for (const chain of [left, right]) {
    const old = g.bytesToHex(g.encodeSpendCalldata(await curveSpend(chain, a, second, g.ZERO_WORD, 1)));
    await assert.rejects(() => chain.call(a.hybrid, old), e => e instanceof RpcError && /revert/i.test(e.reason));
    const valid = g.bytesToHex(g.encodeSpendCalldata(await curveSpend(chain, a, replacement, rotatedSalt, 1)));
    await chain.call(a.hybrid, valid);
  }

  const active = await sessionLane(left, a, replacement, rotatedSalt, s, p, rows);
  const digest = g.migraDigest(a.hybrid, a.root, s.compact, s.compactHash, p.policyHash);
  const migration = g.bytesToHex(g.encodeMigraCalldata({ certificates: [], opening: a.pq, module: s.compact, moduleCodeHash: s.compactHash,
    initPolicyHash: p.policyHash, pair: await pair(a, digest) }));
  const compactSpends = [];
  for (const chain of [left, right]) {
    const r = await chain.send(a.hybrid, migration);
    row(rows, "replay signed MIGRA", chain, migration, r);
    assert.equal(eventCount(r, a.hybrid, g.TOPIC_MIGRATED), 1);
    assert.equal(await chain.storage(a.hybrid, g.STATE_SLOT) & g.MODE_PQ, g.MODE_PQ);
    await assert.rejects(() => chain.call(a.hybrid, initialSpend), e => isRevert(e, "BadState()"));
    await chain.send(a.hybrid, packed(g.COMPACT_V2_SELECTORS.SEL_ENROLL_POLICY, p.enrollment));
    const epoch = Number((await chain.storage(a.hybrid, g.MODULE_SLOT)) >> 160n);
    assert.equal(epoch, chain === left ? 4 : 1);
    const spend = falconSpend(chain, a, s, p, a.hybrid, epoch, 1n, false);
    const balance = await chain.balance(RECIPIENT);
    const paid = await chain.send(a.hybrid, spend);
    assert.equal(await chain.balance(RECIPIENT), balance + 1n);
    const verifications = frames(await chain.trace(paid)).filter(f => f.type === "STATICCALL" && f.to?.toLowerCase() === s.verifier);
    assert.equal(verifications.length, 2);
    for (const f of verifications) {
      assert.equal(f.output, word(1));
      assert.ok(BigInt(f.gasUsed) <= BigInt(VERIFIER_GAS));
    }
    compactSpends.push({ chain: chain.id, verifier: verifications.map(f => Number(BigInt(f.gasUsed))),
      verifierGasLimit: VERIFIER_GAS, receipt: Number(BigInt(paid.gasUsed)) });
    row(rows, "two-seat Falcon spend", chain, spend, paid);
  }
  assert.equal(await epNonce(left, a.hybrid), active.nonce);
  await signatureRejected(left, active.pending);
  return { session: active.gas, compactSpends };
}
async function nativeLane(chain: Chain, a: Accounts, s: Setup, p: Policy, entry: Address, rows: Row[]) {
  const operation = falconSpend(chain, a, s, p, a.native, 1, 0n, true);
  const data = entryBytes(a.nativeCommitment, a.nativeWire, operation);
  const before = await chain.balance(RECIPIENT);
  if (chain.id === CHAINS[0]) {
    // Change a Falcon signature byte in the first spend, keeping the valid birth intact.
    const corrupt = g.hexToBytes(data);
    const signatureAt = 34 + size(a.nativeWire) + 6 + size(p.enrollment) + 7;
    corrupt[signatureAt] = 0;
    const failure = await chain.send(entry, g.bytesToHex(corrupt), { revert: true });
    const trace = frames(await chain.trace(failure));
    assert.ok(trace.some(f => f.to?.toLowerCase() === s.verifier && (f.output === word(0) || f.error)), "reached rejecting Falcon verifier");
    assert.equal(await chain.code(a.native), "0x");
    assert.equal(await chain.storage(a.native, g.STATE_SLOT), 0n);
    assert.equal(await chain.balance(RECIPIENT), before);
    assert.equal(failure.logs.length, 0);
    row(rows, "failed first spend rolls back birth", chain, g.bytesToHex(corrupt), failure);
  }
  const r = await chain.send(entry, data, { from: chain.id === CHAINS[0] ? RELAYER : OTHER });
  assert.equal(eventCount(r, a.native, g.TOPIC_DISCOVER), 0);
  assert.equal(await chain.balance(RECIPIENT), before + 1n);
  assert.equal(await chain.storage(a.native, g.STATE_SLOT, r.blockNumber), g.ANCHORED | g.MODE_PQ | 1n);
  assert.equal(await chain.storage(a.native, g.MODULE_SLOT), (1n << 160n) | BigInt(s.compact));
  assert.equal(await chain.storage(a.native, g.INIT_POLICY_SLOT), BigInt(p.policyHash));
  await assert.rejects(() => chain.call(a.native, g.SEL_SPEND), e => isRevert(e, "BadState()"));
  row(rows, "PQ-only deployment, enrollment and first spend", chain, data, r);
}
export async function live(seed: Hex, manifestPath: string) {
  const raw = await document(resolve(manifestPath));
  const manifest = g.loadDeploymentManifest(raw, { allowNonCanonical: true });
  const core = setting("GLAUX_OUT_DIR");
  const compact = setting("GLAUX_COMPACT_OUT_DIR");
  const runtime = await setupRuntime("ENTRYPOINT_V07_RUNTIME");
  const artifacts = { token: await bytecode(core, "Erc20Fixture"), registry: await bytecode(compact, "CompactKeyRegistry"),
    verifier: await bytecode(compact, "Falcon512PaddedKeccak"), compact: await bytecode(compact, "CompactModuleV2"),
    adapter: await bytecode(core, "Glaux7579Adapter"), validator: await bytecode(core, "FalconSessionValidator") };
  setting("GLAUX_FALCON_SIGNER");
  const processes: ReturnType<typeof nodeProcess>[] = [];
  const stop = () => Promise.all(processes.map(proc => proc.stop()));
  const interrupt = () => { void stop().then(() => process.exit(130)); };
  const terminate = () => { void stop().then(() => process.exit(143)); };
  process.once("SIGINT", interrupt);
  process.once("SIGTERM", terminate);
  try {
    const open = async (id: number) => {
      const proc = nodeProcess(id);
      processes.push(proc);
      return proc.ready();
    };
    const left = await open(CHAINS[0]);
    const right = await open(CHAINS[1]);
    assert.notEqual(left.port, right.port);
    const s = await setup(left, raw, manifest, runtime, artifacts);
    assert.deepEqual(await setup(right, raw, manifest, runtime, artifacts), s);
    const p = compactPolicy(s);
    const a = await accounts(seed, manifest.addresses.I, { initialModule: s.compact, initialModuleCodeHash: s.compactHash, initPolicyHash: p.policyHash });
    const rows: Row[] = [];
    for (const chain of [left, right]) await preFund(chain, a, s, rows);
    const gas = await hybridLane(left, right, a, s, p, manifest, seed, rows);
    for (const chain of [left, right]) await nativeLane(chain, a, s, p, manifest.addresses.Entry, rows);
    return { mode: "live", hardfork: "osaka", pillars: 8, chainIds: CHAINS, hybrid: a.hybrid, native: a.native, gas, rows };
  } finally {
    try { await stop(); } finally {
      process.off("SIGINT", interrupt);
      process.off("SIGTERM", terminate);
    }
  }
}
async function main() {
  const args = parseArgs({ options: { offline: { type: "boolean" }, seed: { type: "string", default: "0x01" },
    manifest: { type: "string" }, json: { type: "string" } } }).values;
  const seed = g.toHex(args.seed, "seed");
  if (size(seed) === 0) throw new EnvironmentError("expected a nonempty public demo seed");
  const report = args.offline ? await offline(seed) : await live(seed, args.manifest ?? setting("GLAUX_MANIFEST"));
  if (args.json) await writeFile(args.json, JSON.stringify(report, null, 2) + "\n");
  if ("rows" in report) {
    console.table(report.rows);
    console.table([report.gas.session]);
    console.table(report.gas.compactSpends);
    console.log("DEMO_COMPLETE pillars=8/8");
  } else console.log(JSON.stringify(report));
}
if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  main().catch((e: unknown) => {
    console.error(e instanceof Error ? e.message : String(e));
    process.exitCode = e instanceof EnvironmentError ? 2 : 1;
  });
}
