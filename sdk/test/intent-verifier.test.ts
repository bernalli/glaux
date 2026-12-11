// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { it } from "node:test";
import { bytesToHex, type Address, type Hex } from "../src/bytes.js";
import {
  type DecodedCall, type PqOpening, buildCurveOpening, curveKeySlotHash, pqOpeningRoot,
  encodeConfigCalldata, encodeExecute4337Calldata, encodeMigraCalldata, encodePqCertCalldata,
  encodePqSetModuleCalldata, encodePqSpendCalldata, encodeSpendCalldata, encodeUpdateAndSpendCalldata,
  encodeUpgradeCalldata, encodeUserOpSignature,
} from "../src/codec/index.js";
import { keyId, pqRoot } from "../src/commitment.js";
import {
  KIND_SECP256K1_RAW, OP_INIT_RESERVE, OP_REPLACE, SEL_CONFIG, SEL_EXEC4337,
  SEL_MIGRA, SEL_PQ_CERT, SEL_PQ_MODULE, SEL_PQ_SPEND, SEL_SPEND, SEL_UPDATE_SPEND, SEL_UPGRADE, ZERO_WORD,
} from "../src/constants.js";
import {
  upgradeDigest, callsHash, configDigest, migraDigest, pqcertDigest, pqmoduleDigest, pqspendDigest, spendDigest, useropDigest,
} from "../src/digests.js";
import { type PackedUserOperation, computeUserOpHash, packAccountGasLimits, packGasFees } from "../src/erc4337.js";
import { CodecError, CommitmentError } from "../src/errors.js";
import { inspectAccountCalldata, verifyClearSigningIntent } from "../src/intent/verifier.js";

const account: Address = `0x${"11".repeat(20)}`;
const token: Address = `0x${"22".repeat(20)}`;
const recipient: Address = `0x${"33".repeat(20)}`;
const id: Hex = `0x${"44".repeat(32)}`;
const id2: Hex = `0x${"55".repeat(32)}`;
const context = { account, chainId: 1n, nonce: 0n, updateNonce: 4n, moduleEpoch: 5n };
const key0 = { kind: KIND_SECP256K1_RAW, key: account } as const;
const key1 = { ...key0, key: recipient };
const state = { n: 3, slotHashes: [curveKeySlotHash(key0), curveKeySlotHash(key1), id], pqRoot: ZERO_WORD, salt: ZERO_WORD };
const opening = buildCurveOpening(state, 0, key0, 1, key1);
const sig = { kind: KIND_SECP256K1_RAW, r: id, s: id2 } as const;
const quorum = { opening, sig0: sig, sig1: sig };
const change = { ...quorum, op: OP_REPLACE, index: 1, oldSalt: ZERO_WORD, newSalt: id, pqRoot: ZERO_WORD, newKey: key0, newSig: sig } as const;
const native: DecodedCall = { to: recipient, value: 3n, data: "0x", minCallGas: 25_000 };
const spend = { ...quorum, validUntil: 100n, calls: [native] };
const pqOpening: PqOpening = { pqEpoch: 1, keyIds: [id, id2, ZERO_WORD, ZERO_WORD] };
const proof = { index: 0, pk: id, sig: `0x${"00".repeat(7856)}` as Hex };
const pair = { a: proof, b: { ...proof, index: 1 } };
const cert = { opening: pqOpening, newKeyIds: [id2, id, ZERO_WORD, ZERO_WORD], pair, proofs: [] };
const module = { opening: pqOpening, pair, module: recipient, moduleCodeHash: id2, initPolicyHash: id };

it("recomputes operation digests, displays all compact selectors and rejects trailing bytes", () => {
  const hash = callsHash(spend.calls);
  const root = pqOpeningRoot(pqOpening);
  const expectedSpend = spendDigest(account, 1, 0, spend.validUntil, hash);
  const expectedChange = configDigest(account, 5, change.op, change.index, curveKeySlotHash(change.newKey), change.newSalt);
  const fixtures = [
    [SEL_SPEND, "glaux.spend", encodeSpendCalldata(spend), expectedSpend, undefined],
    [SEL_CONFIG, "glaux.config", encodeConfigCalldata({ block: change }), expectedChange, "DEFERRED_CONFIG_CHANGE"],
    [SEL_UPDATE_SPEND, "glaux.updateAndSpend", encodeUpdateAndSpendCalldata({ blocks: [change], spend }),
      expectedSpend, "DEFERRED_CONFIG_CHANGE"],
    [SEL_PQ_SPEND, "glaux.pqSpend", encodePqSpendCalldata({ ...spend, opening: pqOpening, pair }),
      pqspendDigest(account, root, 1, 0, 100, hash), undefined],
    [SEL_PQ_MODULE, "glaux.pqSetModule", encodePqSetModuleCalldata(module),
      pqmoduleDigest(account, root, 6, recipient, id2, id), "PQ_MODULE_CHANGE"],
    [SEL_MIGRA, "glaux.migra", encodeMigraCalldata({ ...module, certificates: [] }),
      migraDigest(account, root, recipient, id2, id), "PQ_MIGRATION"],
    [SEL_PQ_CERT, "glaux.pqCert", encodePqCertCalldata({ modePq: true, certificates: [cert] }),
      pqcertDigest(account, root, pqRoot(2, cert.newKeyIds)), "DEFERRED_CONFIG_CHANGE"],
    [SEL_EXEC4337, "glaux.execute4337WithCallGas",
      encodeExecute4337Calldata({ expectedConfig: id, expectedUpdateNonce: 4, calls: spend.calls }), undefined, undefined],
  ] as const;
  for (const [selector, operation, calldata, digest, risk] of fixtures) {
    const result = verifyClearSigningIntent({ ...context, calldata, expectedSelector: selector, ...(digest && { expectedDigest: digest }) });
    assert.equal(result.operation, operation);
    assert.equal(result.selector, selector);
    assert.equal(result.digest, digest);
    assert.ok(result.displayLines.some((line) => line.includes(account)));
    const chainBound = [SEL_SPEND, SEL_PQ_SPEND, SEL_UPDATE_SPEND, SEL_EXEC4337].includes(selector);
    assert.equal(result.displayLines.includes("Chain ID 1"), chainBound);
    assert.equal(result.displayLines.includes("Scope: All chains (chain-agnostic)"), !chainBound);
    if (risk) assert.ok(result.risks.includes(risk));
    if (selector === SEL_UPDATE_SPEND) assert.deepEqual(result.digests.map((d) => d.digest), [expectedChange, expectedSpend]);
    assert.throws(() => inspectAccountCalldata(`${bytesToHex(calldata)}ff`), CodecError);
    assert.throws(() => inspectAccountCalldata(calldata.subarray(0, -1)), CodecError);
  }
});

it("anchors each PQ operation to the supplied root before applying any certificates", () => {
  const secondOpening = { pqEpoch: 2, keyIds: cert.newKeyIds };
  const second = { ...cert, opening: secondOpening, newKeyIds: pqOpening.keyIds };
  const finalOpening = { pqEpoch: 3, keyIds: second.newKeyIds };
  const certificates = [cert, second];
  const hashCertificates = certificates.map((entry) => ({
    ...entry, opening: { ...entry.opening, n: 3, slotHashes: state.slotHashes, salt: id },
  }));
  for (const calldata of [
    encodePqSpendCalldata({ ...spend, opening: pqOpening, pair }),
    encodePqSetModuleCalldata(module),
    encodePqCertCalldata({ modePq: true, certificates }),
    encodePqCertCalldata({ modePq: false, certificates: hashCertificates }),
    encodeMigraCalldata({ ...module, certificates: [] }),
    encodeMigraCalldata({ ...module, certificates, opening: finalOpening }),
  ]) {
    const original = verifyClearSigningIntent({ ...context, calldata });
    const checked = verifyClearSigningIntent({ ...context, calldata, currentPqRoot: pqOpeningRoot(pqOpening) });
    assert.deepEqual(checked.digests, original.digests);
    for (const stale of [ZERO_WORD, pqOpeningRoot(secondOpening), pqOpeningRoot(finalOpening)]) {
      assert.throws(() => inspectAccountCalldata(calldata, { currentPqRoot: stale }), CommitmentError);
    }
    assert.throws(() => inspectAccountCalldata(calldata, { currentPqRoot: "0x" }), CodecError);
  }
});

it("requires the signed state to match and preserves the scope of each certificate", () => {
  const calldata = encodeSpendCalldata(spend);
  const expectedDigest = spendDigest(account, 1, 0, spend.validUntil, callsHash(spend.calls));
  assert.throws(() => verifyClearSigningIntent({ ...context, calldata, expectedSelector: SEL_PQ_SPEND }), CommitmentError);
  for (const overrides of [
    { account: recipient }, { chainId: 2 }, { nonce: 1 },
    { calldata: encodeSpendCalldata({ ...spend, validUntil: 101n }) },
    { calldata: encodeSpendCalldata({ ...spend, calls: [{ ...native, minCallGas: 25_001 }] }) },
  ]) {
    assert.throws(() => verifyClearSigningIntent({ ...context, calldata, expectedDigest, ...overrides }), CommitmentError);
  }
  assert.throws(() => verifyClearSigningIntent({ calldata, expectedDigest }), CommitmentError);
  assert.throws(() => inspectAccountCalldata("0xab"), CodecError);
  assert.deepEqual(verifyClearSigningIntent({ calldata, account, chainId: 1 }).missingContext, ["nonce"]);
  const second = { ...cert, opening: { pqEpoch: 2, keyIds: cert.newKeyIds }, newKeyIds: pqOpening.keyIds };
  const batch = encodePqCertCalldata({ modePq: true, certificates: [cert, second] });
  const inspected = verifyClearSigningIntent({ account, calldata: batch });
  assert.equal(inspected.digests.length, 2);
  assert.equal(inspected.digest, undefined);
  assert.throws(() => verifyClearSigningIntent({ account, calldata: batch, expectedDigest: inspected.digests[0]!.digest }), CommitmentError);
  assert.throws(() => inspectAccountCalldata(batch, { modePq: false }), CodecError);
  const hashCert = { ...cert, opening: { ...pqOpening, n: 3, slotHashes: state.slotHashes, salt: id } };
  const hashBatch = encodePqCertCalldata({ modePq: false, certificates: [hashCert] });
  assert.equal(verifyClearSigningIntent({ account, calldata: hashBatch }).digest, inspected.digests[0]!.digest);
  // The account requires each certificate, and the MIGRA tail, to open the root the previous certificate leaves.
  const broken = encodePqCertCalldata({ modePq: true, certificates: [cert, { ...second, opening: pqOpening }] });
  assert.throws(() => inspectAccountCalldata(broken, { modePq: true }), CommitmentError);
  const hashSecond = { ...second, opening: { ...second.opening, n: 3, slotHashes: state.slotHashes, salt: id } };
  assert.equal(inspectAccountCalldata(encodePqCertCalldata({ modePq: false, certificates: [hashCert, hashSecond] }),
    { account, modePq: false }).digests.length, 2);
  const otherSalt = { ...hashSecond, opening: { ...hashSecond.opening, salt: id2 } };
  assert.throws(() => inspectAccountCalldata(encodePqCertCalldata({ modePq: false, certificates: [hashCert, otherSalt] }),
    { modePq: false }), CommitmentError);
  const migration = { ...module, certificates: [cert] };
  assert.equal(inspectAccountCalldata(encodeMigraCalldata({ ...migration, opening: second.opening }), { account }).digest,
    migraDigest(account, pqRoot(2, cert.newKeyIds), recipient, id2, id));
  assert.throws(() => inspectAccountCalldata(encodeMigraCalldata(migration)), CommitmentError);
});

it("uses the new root and bumped update nonce for reserve initialization", () => {
  const newKeyIds = [id, ZERO_WORD, ZERO_WORD, ZERO_WORD];
  const block = { ...quorum, op: OP_INIT_RESERVE, index: 0, pqRoot: ZERO_WORD, oldSalt: ZERO_WORD, newSalt: id,
    oldPqOpening: { pqEpoch: 0, keyIds: Array<Hex>(4).fill(ZERO_WORD) }, newKeyIds, reserveProofs: [proof] } as const;
  const calldata = encodeConfigCalldata({ block });
  assert.equal(verifyClearSigningIntent({ ...context, calldata }).digest,
    configDigest(account, 5, OP_INIT_RESERVE, 0, pqRoot(1, newKeyIds), id));
});

function abi(selector: string, ...args: readonly (bigint | Address)[]): Hex {
  return `0x${selector}${args.map((value) => BigInt(value).toString(16).padStart(64, "0")).join("")}`;
}

function inspectCall(data: Hex, to = token) {
  const calldata = encodeSpendCalldata({ ...spend, calls: [{ ...native, to, data }] });
  return inspectAccountCalldata(calldata, { account, tokenLabels: { [token]: { symbol: "TOK", decimals: 2 } } });
}

it("renders native value, gas, token arguments and the risks attached to each approval", () => {
  for (const [data, kind, risks] of [
    ["0x", "native", []],
    [abi("a9059cbb", recipient, 120n), "transfer", []],
    [abi("23b872dd", account, recipient, 120n), "transferFrom", []],
    [abi("095ea7b3", recipient, 0n), "approve", []],
    [abi("095ea7b3", recipient, (1n << 255n) - 1n), "approve", ["NONZERO_APPROVAL"]],
    [abi("095ea7b3", recipient, 1n << 255n), "approve", ["UNLIMITED_APPROVAL"]],
    [abi("39509351", recipient, 1n), "increaseAllowance", ["NONZERO_APPROVAL"]],
    [abi("a22cb465", recipient, 0n), "setApprovalForAll", []],
    [abi("a22cb465", recipient, 1n), "setApprovalForAll", ["OPERATOR_APPROVAL_ALL"]],
    [abi("87517c45", token, recipient, 120n, 123n), "permit2Approve", ["PERMIT2_APPROVAL", "NONZERO_APPROVAL"]],
  ] as const) {
    const result = inspectCall(data);
    assert.equal(result.calls[0]?.kind, kind);
    assert.deepEqual(result.risks, risks);
    const line = result.displayLines.find((text) => text.startsWith("Call 1 "))!;
    assert.ok(line.includes(token) && line.includes("3 wei") && line.includes("minCallGas=25000"));
    assert.ok(line.includes("0.000000000000000003 ETH"));
    if (risks.length) assert.ok(result.displayLines.includes("Call 1 risks: " + risks.join(", ")));
    assert.equal(result.displayLines.includes("Risks: " + risks.join(", ")), risks.length > 0);
    if (["transfer", "transferFrom", "permit2Approve"].includes(kind)) {
      assert.ok(line.includes(recipient) && line.includes("amount=120") && line.includes("1.20 TOK"));
    }
    if (kind === "permit2Approve") assert.ok(line.includes("expiration=123"));
  }
  assert.ok(inspectCall("0x", account).risks.includes("SELF_CALL"));
  const uppercaseAccount: Address = `0x${"aB".repeat(20)}`;
  const to = uppercaseAccount.toLowerCase() as Address;
  assert.ok(inspectAccountCalldata(encodeSpendCalldata({ ...spend, calls: [{ ...native, to }] }),
    { account: uppercaseAccount }).risks.includes("SELF_CALL"));
});

it("leaves malformed, noncanonical and foreign ABI data blind", () => {
  for (const data of [
    "0x01", "0xdeadbeef", "0xa9059cbb",
    `${abi("a9059cbb", recipient, 120n)}00`,
    abi("095ea7b3", 1n << 160n, 100n),
    abi("a22cb465", recipient, 2n),
    abi("87517c45", token, recipient, 1n << 160n, 5n),
    abi("87517c45", token, recipient, 5n, 1n << 48n),
  ] as const) {
    const inspected = inspectCall(data, account);
    assert.equal(inspected.calls[0]?.kind, "unknown");
    assert.deepEqual(inspected.risks, ["SELF_CALL", "BLIND_CALLDATA"]);
  }
});

it("uses the high bit of the uint160 Permit2 amount for unlimited approvals", () => {
  for (const [amount, risk] of [
    [0n, undefined], [(1n << 159n) - 1n, "NONZERO_APPROVAL"], [1n << 159n, "UNLIMITED_APPROVAL"],
    [(1n << 160n) - 1n, "UNLIMITED_APPROVAL"],
  ] as const) {
    const result = inspectCall(abi("87517c45", token, recipient, amount, 123n));
    assert.deepEqual(result.risks, risk ? ["PERMIT2_APPROVAL", risk] : ["PERMIT2_APPROVAL"]);
  }
});

it("displays the ERC-4337 envelope and its absolute fee cap before signing", () => {
  const calldata = encodeExecute4337Calldata({ expectedConfig: id, expectedUpdateNonce: 4, calls: spend.calls });
  const base = { sender: account, nonce: 3n, initCode: "0x", callData: bytesToHex(calldata),
    accountGasLimits: packAccountGasLimits(20, 40), preVerificationGas: 10n, gasFees: packGasFees(2, 5),
    paymasterAndData: "0x", signature: "0x" } as const;
  const paymaster = (address: Address, verification: number, postOp: number, data = "abcd"): Hex =>
    `${address}${verification.toString(16).padStart(32, "0")}${postOp.toString(16).padStart(32, "0")}${data}`;
  // Inspect the unsigned operation without an expiry so a digest cannot distinguish the summaries.
  const display = (fields: Partial<PackedUserOperation> = {}) =>
    inspectAccountCalldata(calldata, { ...context, userOperation: { ...base, ...fields } }).displayLines;
  const self = display();
  for (const line of ["Nonce: 3", "Init code: none", "Paymaster: Self-funded", "Max authorized fee: 350 wei"]) {
    assert.ok(self.includes(line), line);
  }
  const sponsored = { initCode: account, paymasterAndData: paymaster(token, 60, 70) };
  const summary = display(sponsored);
  for (const line of ["Init code: present", `Paymaster: ${token}`, "Max authorized fee: 1000 wei"]) {
    assert.ok(summary.includes(line), line);
  }
  for (const changes of [
    { nonce: 4n }, { initCode: recipient }, { accountGasLimits: packAccountGasLimits(21, 39) },
    { accountGasLimits: packAccountGasLimits(19, 40), preVerificationGas: 11n },
    { gasFees: packGasFees(3, 5) }, { gasFees: packGasFees(2, 6) },
    { paymasterAndData: paymaster(token, 61, 69) }, { paymasterAndData: paymaster(recipient, 60, 70) },
    { paymasterAndData: paymaster(token, 60, 70, "abce") },
  ]) assert.notDeepEqual(display({ ...sponsored, ...changes }), summary);
  for (const truncated of ["0x01", token, paymaster(token, 60, 70, "").slice(0, -2)] as const) {
    assert.throws(() => display({ paymasterAndData: truncated as Hex }), CodecError);
  }
});

it("binds the full ERC-4337 envelope and its expiry to the inspected callData", () => {
  const calldata = encodeExecute4337Calldata({ expectedConfig: id, expectedUpdateNonce: 4, calls: spend.calls });
  const userOperation = { sender: account, nonce: 3n, initCode: "0x", callData: bytesToHex(calldata),
    accountGasLimits: ZERO_WORD, preVerificationGas: 100n, gasFees: ZERO_WORD, paymasterAndData: "0x",
    signature: bytesToHex(encodeUserOpSignature({ ...quorum, validUntil: 35n })) } as const;
  const expectedDigest = useropDigest(account, computeUserOpHash(userOperation, 1), 35);
  assert.equal(verifyClearSigningIntent({ ...context, calldata, userOperation, expectedDigest }).digest, expectedDigest);
  for (const changed of [{ sender: recipient }, { callData: "0x" as const }, { nonce: 4n }]) {
    assert.throws(() => verifyClearSigningIntent({ ...context, calldata, userOperation: { ...userOperation, ...changed }, expectedDigest }), CommitmentError);
  }
  assert.throws(() => verifyClearSigningIntent({ ...context, calldata, userOperation, validUntil: 36n }), CommitmentError);
  const unsigned = { ...userOperation, signature: "0x" as const };
  assert.deepEqual(verifyClearSigningIntent({ ...context, calldata, userOperation: unsigned }).missingContext, ["validUntil"]);
  assert.equal(verifyClearSigningIntent({ ...context, calldata, userOperation: unsigned, validUntil: 35n }).digest, expectedDigest);
});

it("binds the cross-chain activation to the account, full reserve, target, expiry and epoch window", () => {
  const opening = { pqEpoch: 1, keyIds: [keyId(id), keyId(id2), ZERO_WORD, ZERO_WORD] } as const;
  const pqRoot = pqOpeningRoot(opening);
  const pair = { a: proof, b: { ...proof, pk: id2, index: 1 } };
  const op = { tag: 0, epoch: 65537, expiry: 12345n, target: recipient, codeHash: id, opening, pair } as const;
  const calldata = encodeUpgradeCalldata(op);
  const input = { account, chainId: 99, calldata, currentEpoch: 1, currentPqRoot: pqRoot, expectedSelector: SEL_UPGRADE };
  const expectedDigest = upgradeDigest(account, recipient, id, op.epoch, op.expiry, pqRoot);
  const result = verifyClearSigningIntent({ ...input, expectedDigest });
  assert.ok(result.displayLines.includes("Scope: All chains (chain-agnostic)"));
  assert.ok(!result.displayLines.includes("Chain ID 99"));
  assert.deepEqual(result.upgrade, { tag: 0, account, target: recipient, codeHash: id, currentEpoch: 1n,
    n: 65537n, validUntil: 12345n, pqRoot, chainId: 0n, seats: [0, 1] });
  for (const field of [account, recipient, id, pqRoot, "65537", "12345", "chainId=0"]) {
    assert.ok(result.displayLines.join(" ").includes(field));
  }
  for (const bad of [{ currentEpoch: 0 }, { currentEpoch: op.epoch }, { currentPqRoot: ZERO_WORD },
    { account: token, expectedDigest }, { calldata: calldata.subarray(0, -1) },
    { calldata: encodeUpgradeCalldata({ ...op, expiry: 0n }) },
    { calldata: encodeUpgradeCalldata({ ...op, pair: { a: pair.b, b: pair.a } }) },
    { calldata: encodeUpgradeCalldata({ ...op, pair: { ...pair, b: { ...pair.b, pk: id } } }) }]) {
    assert.throws(() => verifyClearSigningIntent({ ...input, ...bad }));
  }
  // An epoch outside any window must not yield a signable digest when the account's epoch or root is not supplied.
  const exhausting = encodeUpgradeCalldata({ ...op, epoch: 0xffffffff });
  for (const [omitted, rest] of [
    ["currentEpoch", { account, calldata: exhausting, currentPqRoot: pqRoot }],
    ["currentPqRoot", { account, calldata, currentEpoch: 1 }],
  ] as const) {
    const partial = verifyClearSigningIntent(rest);
    assert.deepEqual(partial.missingContext, [omitted]);
    assert.equal(partial.digest, undefined);
    assert.deepEqual(partial.digests, []);
    assert.throws(() => verifyClearSigningIntent({ ...rest, expectedDigest }), /no single digest/);
  }
  assert.throws(() => verifyClearSigningIntent({ ...input, calldata: exhausting }), CodecError);
});

it("verifies the exact opaque transport payload and refuses reserved inner selectors", () => {
  const payload = "0xdeadbeef01";
  const calldata = encodeUpgradeCalldata({ tag: 1, payload });
  const result = verifyClearSigningIntent({ calldata, account, expectedSchemePayload: payload });
  assert.ok(result.displayLines.includes("Scope: All chains (chain-agnostic)"));
  assert.ok(result.displayLines.includes("Inner authorization scope: determined by the PQ scheme"));
  assert.deepEqual(result.upgrade, { tag: 1, account, payload });
  assert.ok(result.risks.includes("BLIND_CALLDATA"));
  assert.equal(result.digest, undefined);
  assert.throws(() => verifyClearSigningIntent({ calldata, expectedDigest: ZERO_WORD }));
  assert.throws(() => verifyClearSigningIntent({ calldata, expectedSchemePayload: "0xdeadbeef" }));
  for (const inner of [SEL_UPGRADE, SEL_SPEND, "0xe5a63915"]) {
    assert.throws(() => inspectAccountCalldata(`${SEL_UPGRADE}01${inner.slice(2)}`), CodecError);
  }
  assert.throws(() => inspectAccountCalldata("0x1b65ba7c01ff"), CodecError);
});
