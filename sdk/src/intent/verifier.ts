// SPDX-License-Identifier: MIT

import { keccak_256 } from "@noble/hashes/sha3";
import {
  type Address, type BytesLike, type Hex, type Hex32, type UintLike,
  ADDRESS_LENGTH, bytesToHex, bytesToUint, toBytes, toHex, toUint, utf8ToBytes,
} from "../bytes.js";
import {
  type Certificate, type DecodedCall, type Encodable, type PqCert, type UpdateBlock,
  curveKeySlotHash, decodeConfigCalldata, decodeExecute4337Calldata, decodeMigraCalldata,
  decodePqCertCalldata, decodePqSetModuleCalldata, decodePqSpendCalldata, decodeSpendCalldata,
  assertPqPairOrder, decodeUpgradeCalldata, decodeUpdateAndSpendCalldata, decodeUserOpSignature, pqOpeningRoot,
} from "../codec/index.js";
import { checkUpgradeEpoch } from "../journal.js";
import { keyId, moduleConfigSubject, pqRoot } from "../commitment.js";
import {
  ABI_SELECTORS, COMPACT_SELECTORS, OP_SET_MODULE, OP_ADD, OP_INIT_RESERVE, OP_REMOVE, OP_REPLACE, SEL_CONFIG, SEL_EXEC4337, SEL_MIGRA,
  SEL_PQ_CERT, SEL_PQ_MODULE, SEL_PQ_SPEND, SEL_SPEND, SEL_UPDATE_SPEND, SEL_UPGRADE, EMPTY_CODE_HASH, ZERO_ADDRESS, ZERO_WORD,
} from "../constants.js";
import {
  callsHash, configDigest, migraDigest, pqcertDigest, pqmoduleDigest, pqspendDigest,
  spendDigest, upgradeDigest, useropDigest,
} from "../digests.js";
import { type PackedUserOperation, computeUserOpHash, unpackAccountGasLimits, unpackGasFees } from "../erc4337.js";
import { CodecError, CommitmentError } from "../errors.js";

export type IntentRisk = "UNLIMITED_APPROVAL" | "NONZERO_APPROVAL" | "OPERATOR_APPROVAL_ALL"
  | "PERMIT2_APPROVAL" | "BLIND_CALLDATA" | "SELF_CALL" | "DEFERRED_CONFIG_CHANGE" | "PQ_MIGRATION"
  | "PQ_MODULE_CHANGE" | "CORE_UPGRADE";

const reservedSchemeSelectors = new Set([...Object.values(COMPACT_SELECTORS), ...Object.values(ABI_SELECTORS)]);
const chainAgnosticSelectors = new Set([SEL_CONFIG, SEL_PQ_CERT, SEL_MIGRA, SEL_PQ_MODULE, SEL_UPGRADE]);

const operations = {
  [SEL_SPEND]: "glaux.spend", [SEL_UPDATE_SPEND]: "glaux.updateAndSpend",
  [SEL_PQ_SPEND]: "glaux.pqSpend", [SEL_EXEC4337]: "glaux.execute4337WithCallGas",
  [SEL_CONFIG]: "glaux.config", [SEL_PQ_CERT]: "glaux.pqCert", [SEL_MIGRA]: "glaux.migra",
  [SEL_UPGRADE]: "glaux.upgrade", [SEL_PQ_MODULE]: "glaux.pqSetModule",
} as const;
export type IntentOperation = (typeof operations)[Hex];

export interface InspectCalldataOptions {
  readonly account?: Address;
  readonly chainId?: UintLike;
  readonly tokenLabels?: Readonly<Record<string, { readonly symbol: string; readonly decimals: number }>>;
  /** Enforce the on-chain mode's pqCert grammar when known. */
  readonly modePq?: boolean;
  /** Current on-chain spend nonce, before execution. */
  readonly nonce?: UintLike;
  /** Current on-chain configuration nonce, before the first block. */
  readonly updateNonce?: UintLike;
  /** Current module epoch, before the change. */
  readonly moduleEpoch?: UintLike;
  /** Core epoch (zero before the first upgrade). */
  readonly currentEpoch?: UintLike;
  /** Full on-chain PQ root before the operation or its first certificate. Required for core activation. */
  readonly currentPqRoot?: BytesLike;
  /** EntryPoint v0.7 operation whose sender and callData must match the inspected intent. */
  readonly userOperation?: Encodable<PackedUserOperation>;
  /** Expiry for an unsigned userOperation. If signed, its encoded expiry must agree. */
  readonly validUntil?: UintLike;
}

export interface ClearSigningIntentInput extends InspectCalldataOptions {
  readonly calldata: BytesLike;
  readonly expectedDigest?: BytesLike;
  /** Independently supplied inner bytes when verifying a tag-1 scheme call. */
  readonly expectedSchemePayload?: BytesLike;
  readonly expectedSelector?: Hex | IntentOperation;
}

export interface InspectedCall extends DecodedCall {
  readonly kind: "native" | "transfer" | "transferFrom" | "approve" | "increaseAllowance"
    | "setApprovalForAll" | "permit2Approve" | "unknown";
  readonly args: Readonly<Record<string, Address | bigint | boolean>>;
  readonly risks: readonly IntentRisk[];
}

export interface InspectedAccountCalldata {
  readonly operation: IntentOperation;
  readonly selector: Hex;
  readonly upgrade?:
    | { readonly tag: 0; readonly account?: Address; readonly pqRoot: Hex32; readonly target: Address;
        readonly codeHash: Hex32; readonly currentEpoch?: bigint; readonly n: bigint;
        readonly validUntil: bigint; readonly chainId: 0n; readonly seats: readonly [number, number] }
    | { readonly tag: 1; readonly account?: Address; readonly payload: Hex };
  readonly calls: readonly InspectedCall[];
  readonly callsHash?: Hex32;
  readonly risks: readonly IntentRisk[];
  readonly displayLines: readonly string[];
  /** Account operation digest, before any curve voter's seat-specific wrapping. For
   * updateAndSpend or migra this covers the final spend or migration. A certificate batch
   * with multiple votes has only individual digests. */
  readonly digest?: Hex32;
  readonly digests: readonly { readonly subject: string; readonly digest: Hex32 }[];
  readonly missingContext: readonly string[];
}

export type VerifiedClearSigningIntent = InspectedAccountCalldata;

// These signatures identify an ABI shape. They do not authenticate the target contract.
type AbiType = "address" | "uint256" | "uint160" | "uint48" | "bool";
interface AbiMethod {
  kind: Exclude<InspectedCall["kind"], "unknown" | "native">;
  name: string;
  fields: readonly (readonly [string, AbiType])[];
}
const methods: readonly AbiMethod[] = [
  { kind: "transfer", name: "transfer", fields: [["recipient", "address"], ["amount", "uint256"]] },
  { kind: "transferFrom", name: "transferFrom", fields: [["from", "address"], ["recipient", "address"], ["amount", "uint256"]] },
  { kind: "approve", name: "approve", fields: [["spender", "address"], ["amount", "uint256"]] },
  { kind: "increaseAllowance", name: "increaseAllowance", fields: [["spender", "address"], ["amount", "uint256"]] },
  { kind: "setApprovalForAll", name: "setApprovalForAll", fields: [["operator", "address"], ["approved", "bool"]] },
  { kind: "permit2Approve", name: "approve", fields: [["token", "address"], ["spender", "address"], ["amount", "uint160"], ["expiration", "uint48"]] },
];
const abiMethods = new Map(methods.map((method) => {
  const signature = method.name + "(" + method.fields.map(([, type]) => type).join(",") + ")";
  return [bytesToHex(keccak_256(utf8ToBytes(signature)).subarray(0, 4)), method] as const;
}));

function classify(call: DecodedCall, account: Address | undefined): InspectedCall {
  const risks: IntentRisk[] = [];
  if (account === call.to) risks.push("SELF_CALL");
  if (call.data === "0x") return { ...call, kind: "native", args: {}, risks };
  const selector = call.data.slice(0, 10) as Hex;
  const method = abiMethods.get(selector);
  const blind = (): InspectedCall => ({ ...call, kind: "unknown", args: {}, risks: [...risks, "BLIND_CALLDATA"] });
  if (!method || call.data.length !== 10 + 64 * method.fields.length) return blind();
  const args: Record<string, Address | bigint | boolean> = {};
  for (const [i, [name, type]] of method.fields.entries()) {
    const word = call.data.slice(10 + 64 * i, 74 + 64 * i);
    const value = BigInt("0x" + word);
    if (type === "address") {
      if (value >> 160n) return blind();
      args[name] = `0x${word.slice(24)}`;
    } else if (type === "bool") {
      if (value > 1n) return blind();
      args[name] = value === 1n;
    } else {
      if ((type === "uint160" && value >> 160n) || (type === "uint48" && value >> 48n)) return blind();
      args[name] = value;
    }
  }
  if (method.kind === "permit2Approve") risks.push("PERMIT2_APPROVAL");
  if (method.kind === "setApprovalForAll" && args.approved) risks.push("OPERATOR_APPROVAL_ALL");
  if (method.kind === "approve" || method.kind === "increaseAllowance" || method.kind === "permit2Approve") {
    const amount = args.amount as bigint;
    const unlimited = method.kind === "permit2Approve" ? 1n << 159n : 1n << 255n;
    if (amount >= unlimited) {
      risks.push("UNLIMITED_APPROVAL");
    } else if (amount > 0n) {
      risks.push("NONZERO_APPROVAL");
    }
  }
  return { ...call, kind: method.kind, args, risks };
}

function describeCall(call: InspectedCall, labels: InspectCalldataOptions["tokenLabels"]): string {
  const fields = Object.entries(call.args).map(([name, value]) => `${name}=${value}`);
  const token = call.kind === "permit2Approve" ? call.args.token as Address : call.to;
  const label = labels?.[token];
  if (label && call.kind !== "unknown" && call.kind !== "native") {
    if (typeof label.symbol !== "string" || !label.symbol.length || /[\p{C}\p{Zl}\p{Zp}]/u.test(label.symbol)) {
      throw new CodecError("token symbol must contain printable text on a single line");
    }
    const decimals = Number(toUint(label.decimals, 8, "token decimals"));
    if (typeof call.args.amount === "bigint") {
      const digits = call.args.amount.toString().padStart(decimals + 1, "0");
      const formatted = decimals ? digits.slice(0, -decimals) + "." + digits.slice(-decimals) : digits;
      fields.push(`(${formatted} ${label.symbol})`);
    } else {
      fields.push(`token=${label.symbol}`);
    }
  }
  if (call.kind === "unknown") fields.push(`data selector=${call.data.slice(0, 10)}, ${(call.data.length - 2) / 2} bytes`);
  const etherScale = 10n ** 18n;
  const fraction = (call.value % etherScale).toString().padStart(18, "0").replace(/0+$/, "");
  const ether = (call.value / etherScale).toString() + (fraction ? "." + fraction : "");
  return [call.kind, `target=${call.to}`, `value=${call.value} wei (${ether} ETH)`, `minCallGas=${call.minCallGas}`, ...fields].join(" ");
}

function describeUserOperation(op: Encodable<PackedUserOperation>): string[] {
  const { verificationGasLimit, callGasLimit } = unpackAccountGasLimits(op.accountGasLimits);
  const { maxPriorityFeePerGas, maxFeePerGas } = unpackGasFees(op.gasFees);
  const preVerificationGas = toUint(op.preVerificationGas, 256, "userOperation.preVerificationGas");
  const initCode = toBytes(op.initCode, "userOperation.initCode");
  const lines = [
    `Nonce: ${toUint(op.nonce, 256, "userOperation.nonce")}`,
    `Init code: ${initCode.length ? "present" : "none"}`,
    `Gas limits: verification=${verificationGasLimit}, call=${callGasLimit}, pre-verification=${preVerificationGas}`,
    `Fees per gas: maximum=${maxFeePerGas} wei, maximum priority=${maxPriorityFeePerGas} wei`,
  ];
  if (initCode.length) lines.push(`Init code hash: ${bytesToHex(keccak_256(initCode))}`);
  let totalGas = verificationGasLimit + callGasLimit + preVerificationGas;
  const paymaster = toBytes(op.paymasterAndData, "userOperation.paymasterAndData");
  if (paymaster.length === 0) {
    lines.push("Paymaster: Self-funded");
  } else {
    // EntryPoint v0.7 packs an address, two uint128 gas limits, then arbitrary paymaster data.
    const postOpOffset = ADDRESS_LENGTH + 16;
    const dataOffset = postOpOffset + 16;
    if (paymaster.length < dataOffset) throw new CodecError("paymasterAndData must include both paymaster gas limits");
    const verification = bytesToUint(paymaster.subarray(ADDRESS_LENGTH, postOpOffset));
    const postOp = bytesToUint(paymaster.subarray(postOpOffset, dataOffset));
    lines.push(`Paymaster: ${bytesToHex(paymaster.subarray(0, ADDRESS_LENGTH))}`,
      `Paymaster gas limits: verification=${verification}, post-operation=${postOp}`);
    if (paymaster.length > dataOffset) lines.push(`Paymaster data hash: ${bytesToHex(keccak_256(paymaster.subarray(dataOffset)))}`);
    totalGas += verification + postOp;
  }
  lines.push(`Max authorized fee: ${totalGas * maxFeePerGas} wei`);
  return lines;
}

function readCertificates(calldata: Hex, modePq: boolean | undefined): PqCert {
  if (modePq !== undefined) return decodePqCertCalldata(calldata, modePq);
  // Infer a form only when precisely one decoder consumes the entire buffer.
  const matches: PqCert[] = [];
  for (const mode of [false, true]) {
    try {
      matches.push(decodePqCertCalldata(calldata, mode));
    } catch (error) {
      if (!(error instanceof CodecError)) throw error;
    }
  }
  if (matches.length !== 1) throw new CodecError("pqCert requires a unique complete decoding or an explicit modePq");
  return matches[0]!;
}

function updateSubject(block: UpdateBlock): Hex32 {
  if (block.op === OP_SET_MODULE) return moduleConfigSubject(block);
  if (block.op === OP_REMOVE) return ZERO_WORD;
  if (block.op === OP_INIT_RESERVE) return pqRoot(block.oldPqOpening.pqEpoch + 1, block.newKeyIds);
  return curveKeySlotHash(block.newKey);
}

const updateNames = { [OP_SET_MODULE]: "SET_MODULE", [OP_REMOVE]: "REMOVE", [OP_REPLACE]: "REPLACE", [OP_ADD]: "ADD", [OP_INIT_RESERVE]: "INIT_RESERVE" };

function inspect(input: ClearSigningIntentInput): VerifiedClearSigningIntent {
  const calldata = toHex(input.calldata, "calldata");
  const selector = calldata.slice(0, 10) as Hex;
  const operation = operations[selector];
  if (input.expectedSelector !== undefined && input.expectedSelector !== selector && input.expectedSelector !== operation) {
    throw new CommitmentError(`expected selector ${input.expectedSelector}, got ${selector}`);
  }
  if (!operation) throw new CodecError(`unsupported account selector ${selector}`);
  const account = input.account === undefined ? undefined : toHex(
    typeof input.account === "string" ? input.account.toLowerCase() : input.account, "account", 20,
  );
  const chainId = input.chainId === undefined ? undefined : toUint(input.chainId, 256, "chainId");
  const missing = new Set<string>();
  const risks = new Set<IntentRisk>();
  const lines: string[] = [`${operation} (${selector})`];
  if (account !== undefined) lines.push(`Account ${account}`);
  else missing.add("account");
  if (chainAgnosticSelectors.has(selector)) lines.push("Scope: All chains (chain-agnostic)");
  else if (chainId !== undefined) lines.push(`Chain ID ${chainId}`);
  const digests: { subject: string; digest: Hex32 }[] = [];
  let digest: Hex32 | undefined;
  let upgrade: InspectedAccountCalldata["upgrade"];
  let callList: readonly DecodedCall[] = [];
  let hash: Hex32 | undefined;

  function record(subject: string, value: Hex32, primary = false): void {
    digests.push({ subject, digest: value });
    lines.push(`${subject} digest ${value}`);
    if (primary) digest = value;
  }

  function spend(calls: readonly DecodedCall[], validUntil: bigint, root?: Hex32): void {
    callList = calls;
    hash = callsHash(calls);
    lines.push(`Valid until ${validUntil}`);
    if (root !== undefined) lines.push(`PQ root ${root}`);
    if (chainId === undefined) missing.add("chainId");
    if (input.nonce === undefined) missing.add("nonce");
    else {
      const nonce = toUint(input.nonce, 40, "nonce");
      lines.push(`Spend nonce ${nonce}`);
      if (account !== undefined && chainId !== undefined) {
        if (root === undefined) record("Spend", spendDigest(account, chainId, nonce, validUntil, hash), true);
        else record("PQ spend", pqspendDigest(account, root, chainId, nonce, validUntil, hash), true);
      }
    }
  }

  function updates(blocks: readonly UpdateBlock[]): void {
    risks.add("DEFERRED_CONFIG_CHANGE");
    if (selector === SEL_UPDATE_SPEND) lines.push("Configuration changes apply to all chains (chain-agnostic)");
    const current = input.updateNonce === undefined ? undefined : toUint(input.updateNonce, 16, "updateNonce");
    if (current === undefined) missing.add("updateNonce");
    blocks.forEach((block, i) => {
      const subject = updateSubject(block);
      const name = `Configuration change ${i + 1}`;
      lines.push(`${name} ${updateNames[block.op]} slot=${block.index} subject=${subject} newSalt=${block.newSalt}`);
      if (block.op === OP_SET_MODULE) lines.push(`Module ${block.module}, code hash ${block.moduleCodeHash}, initial policy ${block.initPolicyHash}`);
      if (block.op === OP_INIT_RESERVE) lines.push(`Old PQ root ${block.pqRoot}, new keys ${block.newKeyIds.join(" ")}`);
      if (current !== undefined) {
        const next = toUint(current + BigInt(i + 1), 16, "signed updateNonce");
        lines.push(`Signed update nonce ${next}`);
        if (account !== undefined) {
          record(name, configDigest(account, next, block.op, block.index, subject, block.newSalt), selector === SEL_CONFIG);
        }
      }
    });
  }

  function checkedOpeningRoot(opening: Certificate["opening"], previousRoot?: Hex32): Hex32 {
    const root = pqOpeningRoot(opening);
    if (previousRoot !== undefined) {
      if (root !== previousRoot) throw new CommitmentError("opening differs from the PQ root left by the previous certificate");
    } else if (input.currentPqRoot !== undefined && root !== toHex(input.currentPqRoot, "currentPqRoot", 32)) {
      throw new CommitmentError("opening differs from the current full PQ root");
    }
    return root;
  }

  /** The account requires each certificate to open the root (and, outside PQ mode, the slots and salt) the previous
   * one leaves. Returns the root after the last certificate. */
  function certificates(batch: readonly Certificate[]): Hex32 | undefined {
    if (batch.length > 0) risks.add("DEFERRED_CONFIG_CHANGE");
    let root: Hex32 | undefined;
    const first = batch[0]?.opening;
    batch.forEach((cert, i) => {
      const before = checkedOpeningRoot(cert.opening, root);
      const name = `PQ certificate ${i + 1}`;
      const { n, slotHashes, salt } = cert.opening;
      if (first !== undefined && (n !== first.n || salt !== first.salt ||
          (slotHashes ?? []).join() !== (first.slotHashes ?? []).join())) {
        throw new CommitmentError(`${name} opens other slots or salt than the first certificate of the batch`);
      }
      const after = pqRoot(cert.opening.pqEpoch + 1, cert.newKeyIds);
      lines.push(`${name} epoch=${cert.opening.pqEpoch + 1} oldRoot=${before} newRoot=${after}`);
      if (account !== undefined) record(name, pqcertDigest(account, before, after), selector === SEL_PQ_CERT && batch.length === 1);
      root = after;
    });
    return root;
  }

  switch (selector) {
    case SEL_SPEND: {
      const op = decodeSpendCalldata(calldata);
      spend(op.calls, op.validUntil);
      break;
    }
    case SEL_UPDATE_SPEND: {
      const op = decodeUpdateAndSpendCalldata(calldata);
      updates(op.blocks);
      spend(op.spend.calls, op.spend.validUntil);
      break;
    }
    case SEL_PQ_SPEND: {
      const op = decodePqSpendCalldata(calldata);
      spend(op.calls, op.validUntil, checkedOpeningRoot(op.opening));
      break;
    }
    case SEL_CONFIG:
      updates([decodeConfigCalldata(calldata).block]);
      break;
    case SEL_PQ_CERT:
      certificates(readCertificates(calldata, input.modePq).certificates);
      break;
    case SEL_MIGRA: {
      const op = decodeMigraCalldata(calldata);
      risks.add("PQ_MIGRATION");
      const certified = certificates(op.certificates);
      const root = checkedOpeningRoot(op.opening, certified);
      lines.push(`PQ root ${root}, module ${op.module}, code hash ${op.moduleCodeHash}, initial policy ${op.initPolicyHash}`);
      if (account !== undefined) record("Migration", migraDigest(account, root, op.module, op.moduleCodeHash, op.initPolicyHash), true);
      break;
    }
    case SEL_UPGRADE: {
      const op = decodeUpgradeCalldata(calldata);
      if (op.tag === 1) {
        if (reservedSchemeSelectors.has(op.payload.slice(0, 10) as Hex)) {
          throw new CodecError("scheme payload uses a reserved account selector");
        }
        lines.push("Inner authorization scope: determined by the PQ scheme");
        upgrade = { tag: 1, ...(account && { account }), payload: op.payload };
        risks.add("BLIND_CALLDATA");
        lines.push(`Preserved PQ scheme call, opaque payload ${op.payload}`);
        break;
      }
      risks.add("CORE_UPGRADE");
      if (op.target === ZERO_ADDRESS || op.target === account || op.codeHash === ZERO_WORD || op.codeHash === EMPTY_CODE_HASH) {
        throw new CommitmentError("inadmissible upgrade destination or runtime code hash");
      }
      const currentEpoch = input.currentEpoch === undefined ? undefined : toUint(input.currentEpoch, 32, "currentEpoch");
      const n = checkUpgradeEpoch(op.epoch, currentEpoch);
      const root = checkedOpeningRoot(op.opening);
      // Without the account's epoch the window n <= currentEpoch + 65536 cannot be enforced: no digest to sign.
      if (currentEpoch === undefined) missing.add("currentEpoch");
      if (input.currentPqRoot === undefined) missing.add("currentPqRoot");
      if (!op.expiry) throw new CodecError("upgrade validUntil must be positive");
      assertPqPairOrder(op.pair);
      const activeKeys = op.opening.keyIds.filter((id) => id !== ZERO_WORD);
      if (new Set(activeKeys).size !== activeKeys.length || [op.pair.a, op.pair.b].some(
        (seat) => op.opening.keyIds[seat.index] !== keyId(seat.pk),
      )) throw new CommitmentError("upgrade PQ pair does not match distinct keys of the reserve");
      upgrade = { tag: 0, ...(account && { account }), target: op.target, codeHash: op.codeHash,
        pqRoot: root, n, validUntil: op.expiry, chainId: 0n, seats: [op.pair.a.index, op.pair.b.index],
        ...(currentEpoch === undefined ? {} : { currentEpoch }) };
      lines.push(`Full PQ root ${root}`, `Destination ${op.target}, runtime code hash ${op.codeHash}`,
        `Current upgrade epoch ${currentEpoch ?? "unknown"}, proposed epoch ${n}`,
        `Valid until ${op.expiry}, PQ seats ${op.pair.a.index} and ${op.pair.b.index}`,
        "Delivery scope: cross-chain (chainId=0)");
      if (account !== undefined && currentEpoch !== undefined && input.currentPqRoot !== undefined) {
        record("Core upgrade", upgradeDigest(account, op.target, op.codeHash, n, op.expiry, root), true);
      }
      break;
    }
    case SEL_PQ_MODULE: {
      const op = decodePqSetModuleCalldata(calldata);
      risks.add("PQ_MODULE_CHANGE");
      const root = checkedOpeningRoot(op.opening);
      lines.push(`PQ root ${root}, module ${op.module}, code hash ${op.moduleCodeHash}, initial policy ${op.initPolicyHash}`);
      if (input.moduleEpoch === undefined) missing.add("moduleEpoch");
      else {
        const next = toUint(toUint(input.moduleEpoch, 32, "moduleEpoch") + 1n, 32, "signed moduleEpoch");
        lines.push(`Signed module epoch ${next}`);
        if (account !== undefined) record("Module change", pqmoduleDigest(account, root, next, op.module, op.moduleCodeHash, op.initPolicyHash), true);
      }
      break;
    }
    case SEL_EXEC4337: {
      const op = decodeExecute4337Calldata(calldata);
      callList = op.calls;
      hash = callsHash(op.calls);
      lines.push(`Expected configuration ${op.expectedConfig}, update nonce ${op.expectedUpdateNonce}`);
      if (chainId === undefined) missing.add("chainId");
      const userOp = input.userOperation;
      if (userOp === undefined) {
        missing.add("userOperation");
        break;
      }
      const sender = toHex(userOp.sender, "userOperation.sender", 20);
      if ((account !== undefined && account !== sender) || toHex(userOp.callData, "userOperation.callData") !== calldata) {
        throw new CommitmentError("userOperation sender or callData disagrees with the intent");
      }
      lines.push(...describeUserOperation(userOp));
      let expiry = input.validUntil === undefined ? undefined : toUint(input.validUntil, 40, "validUntil");
      if (toHex(userOp.signature, "userOperation.signature") !== "0x") {
        const signed = decodeUserOpSignature(userOp.signature).validUntil;
        if (expiry !== undefined && expiry !== signed) throw new CommitmentError("userOperation validUntil mismatch");
        expiry = signed;
      }
      if (expiry === undefined) missing.add("validUntil");
      else {
        lines.push(`Valid until ${expiry}`);
        if (chainId !== undefined && account !== undefined) {
          record("UserOperation", useropDigest(account, computeUserOpHash(userOp, chainId), expiry), true);
        }
      }
      break;
    }
  }
  const calls = callList.map((call, i) => {
    const inspected = classify(call, account);
    lines.push(`Call ${i + 1} ${describeCall(inspected, input.tokenLabels)}`);
    if (inspected.risks.length > 0) lines.push(`Call ${i + 1} risks: ${inspected.risks.join(", ")}`);
    return inspected;
  });
  if (hash !== undefined) lines.push(`Calls hash ${hash}`);
  if (missing.size > 0) lines.push(`Missing digest context: ${[...missing].join(", ")}`);
  for (const call of calls) for (const risk of call.risks) risks.add(risk);
  if (risks.size > 0) lines.push(`Risks: ${[...risks].join(", ")}`);
  if (input.expectedSchemePayload !== undefined &&
      (upgrade?.tag !== 1 || upgrade.payload !== toHex(input.expectedSchemePayload, "expectedSchemePayload"))) {
    throw new CommitmentError("expected scheme payload mismatch");
  }
  if (input.expectedDigest !== undefined && toHex(input.expectedDigest, "expectedDigest", 32) !== digest) {
    throw new CommitmentError(digest === undefined ? "no single digest available to verify" : "expected digest mismatch");
  }
  return {
    selector, operation, ...(upgrade === undefined ? {} : { upgrade }), calls, ...(hash === undefined ? {} : { callsHash: hash }), risks: [...risks], displayLines: lines,
    ...(digest === undefined ? {} : { digest }), digests, missingContext: [...missing],
  };
}

/** Decode the complete compact operation and render its effects locally. */
export function inspectAccountCalldata(calldata: BytesLike, options: InspectCalldataOptions = {}): InspectedAccountCalldata {
  return inspect({ ...options, calldata });
}

/** Recompute account operation digests from the calldata and caller-supplied state.
 * This is an offline comparison and does not check signatures or fetch on-chain state. */
export function verifyClearSigningIntent(input: ClearSigningIntentInput): VerifiedClearSigningIntent {
  return inspect(input);
}
