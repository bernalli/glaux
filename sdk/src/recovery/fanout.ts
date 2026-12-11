// SPDX-License-Identifier: MIT

import { type Address, type Hex, type Hex32, assertHex, bytesToHex, toUint } from "../bytes.js";
import {
  CERTIFICATES_MAX, type PqCertificate, decodeBirthSegment, decodeUpdateBlock, encodeConfigCalldata,
  encodeInitializeCalldata, encodePqCertCalldata,
} from "../codec/operations.js";
import { rebuildUpdateBlockTransport } from "../codec/transport.js";
import { OP_INIT_RESERVE, ZERO_WORD } from "../constants.js";
import { type DeploymentManifest, loadDeploymentManifest } from "../deployments.js";
import { CodecError } from "../errors.js";
import { optionalRecord, requireChainId, requireKnownFields, requireRecord } from "../support.js";
import {
  type DerivedHistoryState, type RecoveryDescriptor, parseChangeCertificate, validatedRecoveryTimeline,
} from "./descriptor.js";

/** The copy's observed counters and optional reserve root, before any planned call. */
export interface MultichainCopyStatus {
  readonly chainId: bigint;
  readonly anchored: boolean;
  readonly updateNonce: number;
  readonly pqEpoch: number;
  readonly modePq: boolean;
  readonly currentRoot?: Hex32;
}

export interface MultichainFanoutAction {
  readonly kind: "initialize" | "config" | "pq_cert";
  readonly to: Address;
  readonly calldata: Hex;
}

export type MultichainCopyPlan =
  | { readonly chainId: bigint; readonly status: "synced" | "catch_up"; readonly actions: readonly MultichainFanoutAction[] }
  | { readonly chainId: bigint; readonly status: "diverged"; readonly reason: string; readonly actions: readonly [] };

export interface MultichainFanoutPlan {
  readonly account: Address;
  readonly targets: readonly MultichainCopyPlan[];
}

export interface MultichainFanoutOptions {
  readonly trustedManifest?: DeploymentManifest;
  readonly allowNonCanonical?: boolean;
}

type History = ReturnType<typeof validatedRecoveryTimeline>;

function readTarget(input: unknown, index: number): MultichainCopyStatus {
  const name = `targets[${index}]`;
  const target = requireRecord(input, name);
  requireKnownFields(target, ["chainId", "anchored", "updateNonce", "pqEpoch", "modePq", "currentRoot"], name, "a copy status");
  if (typeof target.chainId !== "bigint" || typeof target.updateNonce !== "number" || typeof target.pqEpoch !== "number") {
    throw new CodecError(`${name} requires a bigint chainId and numeric updateNonce and pqEpoch`);
  }
  if (typeof target.anchored !== "boolean" || typeof target.modePq !== "boolean") {
    throw new CodecError(`${name}.anchored and modePq must be booleans`);
  }
  return {
    chainId: requireChainId(target.chainId, `${name}.chainId`),
    updateNonce: Number(toUint(target.updateNonce, 16, `${name}.updateNonce`)),
    pqEpoch: Number(toUint(target.pqEpoch, 32, `${name}.pqEpoch`)),
    anchored: target.anchored,
    modePq: target.modePq,
    ...(target.currentRoot === undefined ? {} : { currentRoot: assertHex(target.currentRoot, `${name}.currentRoot`, 32) }),
  };
}

interface PendingCertificate {
  readonly certificate: PqCertificate;
  readonly before: DerivedHistoryState;
}

/** Only the opening changes between transport formats. The reserve pair and possession proofs are signed. */
function encodeCertificates(batch: readonly PendingCertificate[], modePq: boolean): Hex {
  if (modePq) {
    return bytesToHex(encodePqCertCalldata({ modePq, certificates: batch.map(item => item.certificate) }));
  }
  const certificates = batch.map(({ certificate, before }) => ({
    ...certificate,
    opening: { n: before.n, slotHashes: before.slotHashes, salt: before.salt, ...certificate.opening },
  }));
  return bytesToHex(encodePqCertCalldata({ modePq, certificates }));
}

function planCopy({ descriptor, timeline }: History, target: MultichainCopyStatus): MultichainCopyPlan {
  const { chainId } = target;
  const diverged = (reason: string): MultichainCopyPlan => ({ chainId, status: "diverged", reason, actions: [] });
  const head = timeline[timeline.length - 1]!.state;
  if (target.updateNonce > head.updateNonce || target.pqEpoch > head.pqEpoch) {
    return diverged("Target update nonce or PQ epoch is ahead of the signed history");
  }
  const birth = decodeBirthSegment(descriptor.birth.segment_bytes);
  // A native PQ account never runs in classical mode. Its fresh copy initializes directly into PQ mode.
  const birthIsPq = "initialModule" in birth.opening || birth.opening.n === 0;
  if (target.anchored && birthIsPq && !target.modePq) {
    return diverged("A native PQ copy cannot be anchored in classical mode");
  }
  const effectiveModePq = target.anchored ? target.modePq : birthIsPq;
  const birthState = timeline[0]!.state;
  let classical = birthState;
  let reserve = birthState;
  if (target.anchored) {
    const configAtNonce = timeline.find(({ state }) => state.updateNonce === target.updateNonce);
    const reserveAtEpoch = timeline.find(({ state }) => state.pqEpoch === target.pqEpoch);
    if (!configAtNonce || !reserveAtEpoch) return diverged("Target counters are outside the signed history");
    classical = configAtNonce.state;
    reserve = reserveAtEpoch.state;
    if (target.currentRoot !== undefined && target.currentRoot !== reserve.pqRoot) {
      return diverged("The reported PQ root disagrees with the signed history at the target epoch");
    }
    if (target.modePq && reserve.keyIds.filter(id => id !== ZERO_WORD).length < 2) {
      return diverged("Migration requires two keys in the reserve");
    }
    // Ordinary updates commute with certificates. INIT_RESERVE advances both counters atomically.
    for (const { record, state } of timeline) {
      if (record && "op" in record && record.op === "INIT_RESERVE" &&
          (target.updateNonce >= state.updateNonce) !== (target.pqEpoch >= state.pqEpoch)) {
        return diverged("Target counters disagree about an INIT_RESERVE update");
      }
    }
  } else if (target.updateNonce !== 0 || target.pqEpoch !== 0 || target.modePq ||
      (target.currentRoot !== undefined && target.currentRoot !== ZERO_WORD)) {
    return diverged("An unanchored copy must have zero counters, an empty reserve and classical mode");
  }

  const actions: MultichainFanoutAction[] = [];
  const to = descriptor.account;
  if (!target.anchored) {
    actions.push({ kind: "initialize", to, calldata: bytesToHex(encodeInitializeCalldata({ birth })) });
  }
  let batch: PendingCertificate[] = [];
  const flush = (): void => {
    if (batch.length > 0) {
      actions.push({ kind: "pq_cert", to, calldata: encodeCertificates(batch, effectiveModePq) });
      batch = [];
    }
  };
  for (const { record, state } of timeline) {
    if (record === null) continue;
    if ("block_bytes" in record) {
      if (effectiveModePq || record.update_nonce <= classical.updateNonce) continue;
      flush();
      const signed = decodeUpdateBlock(record.block_bytes);
      // Rebuild only unsigned transport when the copy received certificates in a different order.
      const block = signed.pqRoot === reserve.pqRoot ? signed :
        rebuildUpdateBlockTransport(signed, { ...classical, pqRoot: reserve.pqRoot });
      actions.push({ kind: "config", to, calldata: bytesToHex(encodeConfigCalldata({ block })) });
      classical = state;
      if (signed.op === OP_INIT_RESERVE) reserve = state;
    } else {
      if (record.pq_epoch <= reserve.pqEpoch) continue;
      batch.push({ before: classical, certificate: parseChangeCertificate(record) });
      reserve = state;
      if (batch.length === CERTIFICATES_MAX) flush();
    }
  }
  flush();
  return { chainId, status: actions.length === 0 ? "synced" : "catch_up", actions };
}

/**
 * Plan direct calls to each copy from its reported state to the descriptor head, without RPC or signing.
 * The caller supplies the clone on every target network, deploying it before the initialize call if necessary.
 * A validated descriptor supplies the signed operations. A divergent copy gets a reason and an empty action list.
 */
export function planMultichainFanout(
  descriptor: RecoveryDescriptor,
  targets: readonly MultichainCopyStatus[],
  options?: MultichainFanoutOptions,
): MultichainFanoutPlan {
  const fields = optionalRecord(options, "options", ["trustedManifest", "allowNonCanonical"]);
  const allow = fields.allowNonCanonical;
  if (allow !== undefined && typeof allow !== "boolean") throw new CodecError("options.allowNonCanonical must be a boolean");
  const manifest = fields.trustedManifest === undefined ? undefined :
    loadDeploymentManifest(fields.trustedManifest, { allowNonCanonical: allow === true });
  const history = validatedRecoveryTimeline(descriptor, manifest);
  if (!Array.isArray(targets)) throw new CodecError("targets must be an array of copy statuses");
  return {
    account: history.descriptor.account,
    targets: Array.from(targets, (target, index) => planCopy(history, readTarget(target, index))),
  };
}
