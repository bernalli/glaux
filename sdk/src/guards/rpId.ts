// SPDX-License-Identifier: MIT

import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex, toBytes, utf8ToBytes } from "../bytes.js";
import type { BytesLike, Hex32 } from "../bytes.js";
import { KIND_P256_RAW, KIND_SECP256K1_EIP712 } from "../constants.js";
import { CodecError, CommitmentError } from "../errors.js";

export interface PasskeySlotInput {
  readonly index: number;
  readonly kind: number;
  readonly rpId?: string;
  readonly authenticatorData?: BytesLike;
}

export interface PasskeySlotHash {
  readonly index: number;
  readonly rpIdHash: Hex32;
  readonly rpId?: string;
}

export interface CorrelatedRpIdGroup {
  readonly rpIdHash: Hex32;
  readonly rpId?: string;
  readonly slotIndices: number[];
}

export interface PasskeyRpIdAudit {
  readonly ok: boolean;
  readonly correlatedGroups: CorrelatedRpIdGroup[];
  readonly slotHashes: PasskeySlotHash[];
}

/**
 * Canonical ASCII DNS hostname. International names must already use their ASCII encoding. An all-numeric final
 * label (an IPv4 literal) is refused: WebAuthn requires a domain, never an IP address.
 */
export function normalizeRpId(rpId: string): string {
  if (typeof rpId !== "string" || rpId.trim() !== rpId) {
    throw new CodecError("rpId must be a hostname without surrounding whitespace");
  }
  const host = rpId.endsWith(".") ? rpId.slice(0, -1) : rpId;
  const validLabel = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
  const labels = host.split(".");
  if (host.length > 253 || labels.some(label => !validLabel.test(label))) {
    throw new CodecError("rpId must contain valid ASCII hostname labels");
  }
  if (/^[0-9]+$/.test(labels[labels.length - 1] ?? "")) {
    throw new CodecError("rpId must be a domain name, not an IP address literal");
  }
  return host.toLowerCase();
}

/** Compare all reported relying-party identities, including hash-only authenticator evidence. */
export function auditPasskeyRpIds(slots: readonly PasskeySlotInput[]): PasskeyRpIdAudit {
  if (!Array.isArray(slots)) throw new CodecError("slots must be an array");
  const byIndex = new Map<number, PasskeySlotHash>();
  for (const slot of slots as readonly PasskeySlotInput[]) {
    if (!slot || !Number.isInteger(slot.index) || slot.index < 0 || slot.index > 3) {
      throw new CodecError("slot index must be between 0 and 3");
    }
    if (!Number.isInteger(slot.kind) || slot.kind < KIND_P256_RAW || slot.kind > KIND_SECP256K1_EIP712) {
      throw new CodecError("unknown classical slot kind");
    }
    const rpId = slot.rpId === undefined ? undefined : normalizeRpId(slot.rpId);
    let rpIdHash = rpId === undefined ? undefined : bytesToHex(sha256(utf8ToBytes(rpId)));
    if (slot.authenticatorData !== undefined) {
      const data = toBytes(slot.authenticatorData, "authenticatorData");
      if (data.length < 37) throw new CodecError("authenticatorData must contain at least 37 bytes");
      const observed = bytesToHex(data.subarray(0, 32));
      if (rpIdHash !== undefined && rpIdHash !== observed) {
        throw new CommitmentError(`authenticatorData disagrees with rpId for slot ${slot.index}`);
      }
      rpIdHash = observed;
    }
    if (rpIdHash === undefined) continue;
    const previous = byIndex.get(slot.index);
    if (previous && previous.rpIdHash !== rpIdHash) {
      throw new CommitmentError(`conflicting relying-party evidence for slot ${slot.index}`);
    }
    if (!previous || rpId !== undefined) {
      byIndex.set(slot.index, { index: slot.index, rpIdHash, ...(rpId === undefined ? {} : { rpId }) });
    }
  }
  const slotHashes = [...byIndex.values()].sort((a, b) => a.index - b.index);
  const groups = new Map<Hex32, CorrelatedRpIdGroup>();
  for (const { index, rpIdHash, rpId } of slotHashes) {
    const group = groups.get(rpIdHash);
    const slotIndices = group?.slotIndices ?? [];
    slotIndices.push(index);
    groups.set(rpIdHash, { ...group, rpIdHash, slotIndices, ...(rpId === undefined ? {} : { rpId }) });
  }
  const correlatedGroups = [...groups.values()].filter(group => group.slotIndices.length > 1);
  return { ok: correlatedGroups.length === 0, correlatedGroups, slotHashes };
}

export function assertNoCorrelatedRpIds(slots: readonly PasskeySlotInput[]): void {
  const { correlatedGroups } = auditPasskeyRpIds(slots);
  if (correlatedGroups.length > 0) {
    const groups = correlatedGroups.map(group => `[${group.slotIndices.join(", ")}]`);
    throw new CommitmentError(`shared passkey relying party at slot indices ${groups.join(", ")}`);
  }
}
