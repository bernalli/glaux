// SPDX-License-Identifier: MIT

/**
 * Transport of an update block to a network whose configuration lags behind.
 *
 * The votes of a REPLACE, ADD or REMOVE block sign the configuration nonce, `op`, `index`, the slot hash of the new
 * key, `newSalt`, and the seat of each voter: its index and its slot hash. They sign no chain id, so the same block
 * applies on every network where the account is at the same configuration nonce. Three fields of the block are not
 * signed. They only open the configuration the block applies to, and the account compares them with its own state:
 *
 *     opening    the slot hashes of the other slots, the number of slots and `x = commitX(pqRoot, oldSalt)`
 *     pqRoot     the PQ root the account holds
 *     oldSalt    the salt of the configuration before the block
 *
 * When a network holds another PQ root, another salt or other keys in the slots that do not vote, a block signed
 * once is delivered there by rewriting those three fields for the state of that network. No signature is touched:
 * `sig0`, `sig1`, the new key and its proof of possession, `op`, `index` and `newSalt` are carried over unchanged.
 *
 * INIT_RESERVE is refused. A kind 4 vote on it signs the PQ root that the block replaces and every reserve proof
 * signs that root as well, so the block is bound to one PQ state and its opening cannot be rewritten.
 */

import { type Hex32, WORD_LENGTH, bytesToHex, toHex } from "../bytes.js";
import { OP_ADD, OP_INIT_RESERVE, OP_REMOVE, OP_REPLACE } from "../constants.js";
import { CodecError } from "../errors.js";
import { type UpdateBlock, decodeUpdateBlock, encodeUpdateBlock } from "./operations.js";
import {
  type ConfigState,
  type CurveKey,
  type Encodable,
  buildCurveOpening,
  curveKeySlotHash,
  requireObject,
  smallUint,
  wordList,
} from "./primitives.js";

/** The configuration a network holds before the block: `n`, the slot hashes, the PQ root and the salt. */
export type TransportPreState = ConfigState;

/** The index rule of the account for a block applied to a configuration of `n` slots. */
function requireIndexRule(op: number, index: number, n: number): void {
  if (op === OP_REPLACE && index >= n) {
    throw new CodecError(`REPLACE of slot ${index} does not apply to a target configuration of ${n} slots`);
  }
  if (op === OP_ADD && !(n === 3 && index === 3)) {
    throw new CodecError(
      `ADD applies to a target configuration of 3 slots at index 3, got ${n} slots and index ${index}`,
    );
  }
  if (op === OP_REMOVE && !(n === 4 && index === 3)) {
    throw new CodecError(
      `REMOVE applies to a target configuration of 4 slots at index 3, got ${n} slots and index ${index}`,
    );
  }
}

/** A vote is bound to its seat: the target configuration must hold the key of the voter at the same index. */
function requireVoterSeat(slotHashes: readonly Hex32[], index: number, key: CurveKey, name: string): void {
  if (index >= slotHashes.length) {
    throw new CodecError(`${name} votes at index ${index}, the target configuration has ${slotHashes.length} slots`);
  }
  const expected = curveKeySlotHash(key, name);
  const found = slotHashes[index] as Hex32;
  if (found !== expected) {
    throw new CodecError(
      `${name} is not seated at index ${index} of the target configuration: slot hash ${found}, key ${expected}`,
    );
  }
}

/**
 * Rewrite the unsigned transport fields of a REPLACE, ADD or REMOVE block for the state of another network.
 *
 * `targetPreState` is the configuration the target network holds before the block. The result carries the opening
 * of that configuration for the same two voters, its PQ root as `pqRoot` and its salt as `oldSalt`. Every signed
 * field and every signature is the one of `block`.
 *
 * Refused with `CodecError`: an INIT_RESERVE block, a target configuration that does not seat each voter at the
 * index its vote signs, and a block whose index rule fails on the target number of slots. The configuration nonce
 * is not part of the block: the caller checks that the target network is at the nonce the votes sign.
 */
export function rebuildUpdateBlockTransport(
  block: Encodable<UpdateBlock>,
  targetPreState: Encodable<TransportPreState>,
): UpdateBlock {
  const source = decodeUpdateBlock(encodeUpdateBlock(block));
  if (source.op === OP_INIT_RESERVE) {
    throw new CodecError(
      "an INIT_RESERVE block cannot be rebuilt: its votes and its reserve proofs sign the PQ root it replaces",
    );
  }
  requireObject(targetPreState, "targetPreState");
  const n = smallUint(targetPreState.n, 8, "targetPreState.n");
  if (n !== 3 && n !== 4) {
    throw new CodecError(`targetPreState.n must be 3 or 4, got ${n}`);
  }
  const slotHashes = wordList(targetPreState.slotHashes, "targetPreState.slotHashes", n).map((hash) =>
    bytesToHex(hash),
  );
  const pqRoot = toHex(targetPreState.pqRoot, "targetPreState.pqRoot", WORD_LENGTH);
  const oldSalt = toHex(targetPreState.salt, "targetPreState.salt", WORD_LENGTH);

  requireVoterSeat(slotHashes, source.opening.i0, source.opening.key0, "block.opening.key0");
  requireVoterSeat(slotHashes, source.opening.i1, source.opening.key1, "block.opening.key1");
  requireIndexRule(source.op, source.index, n);

  const opening = buildCurveOpening(
    { n, slotHashes, pqRoot, salt: oldSalt },
    source.opening.i0,
    source.opening.key0,
    source.opening.i1,
    source.opening.key1,
  );
  return decodeUpdateBlock(encodeUpdateBlock({ ...source, opening, pqRoot, oldSalt }));
}
