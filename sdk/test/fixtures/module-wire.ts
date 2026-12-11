// SPDX-License-Identifier: MIT

import type { Hex } from "../../src/bytes.js";

// The committed v0.5 codec corpus ends MIGRA and PQ_MODULE with two 7,889-byte proofs.
// A v0.6 policy word sits immediately before these proofs, even when certificates precede the module.
export const PQ_PAIR_HEX_LENGTH = 2 * 7889 * 2;

export function withInitialPolicy(v050: Hex, policy = "00".repeat(32)): Hex {
  return `${v050.slice(0, -PQ_PAIR_HEX_LENGTH)}${policy}${v050.slice(-PQ_PAIR_HEX_LENGTH)}` as Hex;
}
