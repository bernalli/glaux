// SPDX-License-Identifier: MIT

/**
 * Gas budgets of the calls of a spend.
 *
 * Every call carries a signed `minCallGas`, a `uint32` of at least 1. Before a call, the account requires
 *
 *     gas() >= CALL_OVERHEAD + m + floor((m - 1) / 63)
 *
 * where `m + floor((m - 1) / 63)` is the least gas of which the EIP-150 rule forwards `m`. A call that transfers
 * value to an account with no balance and no code takes `CALL_OVERHEAD_NEW_ACCOUNT` in place of `CALL_OVERHEAD`; a
 * call with zero value never does. `callGasThreshold` is that bound, `batchCallGasFloor` sums it over a batch, and
 * `estimateSignedCallGas` finds the budget to sign for a call by a binary search over `eth_call`.
 *
 * No budget here is a multiple of a past `gasUsed`: such an estimate can sit below what a call needs, because the
 * gas a call uses does not tell the gas its own inner calls must be given.
 */

import { type BytesLike, type UintLike, ADDRESS_LENGTH, toHex, toUint } from "./bytes.js";
import { CALLS_MAX } from "./codec/primitives.js";
import { CALL_OVERHEAD, CALL_OVERHEAD_NEW_ACCOUNT } from "./constants.js";
import type { Call } from "./digests.js";
import { CodecError, GlauxError } from "./errors.js";
import type { Eip1193Provider } from "./signers/types.js";
import {
  optionalRecord,
  requireBlockTag,
  requireKnownFields,
  requireProvider,
  requireRecord,
  rpcQuantity,
  rpcRead,
  toQuantity,
  tryEthCall,
} from "./support.js";

/** Largest `minCallGas`: the field is a `uint32`. */
export const MIN_CALL_GAS_MAX = 0xffff_ffffn;

const OVERHEAD_BITS = 64;

function requireMinCallGas(value: unknown, name: string): bigint {
  const m = toUint(value, 32, name);
  if (m === 0n) {
    throw new CodecError(`${name} must be at least 1`);
  }
  return m;
}

/** Options of `callGasThreshold`. */
export interface CallGasThresholdOptions {
  /**
   * The call transfers value to an account with no balance and no code: the account then requires
   * `CALL_OVERHEAD_NEW_ACCOUNT` in place of `CALL_OVERHEAD`. It defaults to `false`.
   */
  readonly newAccount?: boolean;
}

const CALL_GAS_THRESHOLD_OPTIONS = ["newAccount"] as const;

/** Index-aligned flags for calls that transfer value to an empty account. */
export interface BatchCallGasFloorOptions {
  readonly newAccounts?: readonly boolean[];
}

/**
 * The gas the account requires before a call whose signed budget is `minCallGas`:
 * `CALL_OVERHEAD + m + floor((m - 1) / 63)`, or `CALL_OVERHEAD_NEW_ACCOUNT + m + floor((m - 1) / 63)` when
 * `options.newAccount` is `true`.
 *
 * `minCallGas` is an integer from 1 to `2 ** 32 - 1`; anything else is refused with `CodecError`. `options` must be
 * an object when given, with a boolean `newAccount`: `null`, an array, an unknown option or a `newAccount` that is
 * not a boolean is refused with `CodecError`.
 */
export function callGasThreshold(minCallGas: UintLike, options?: CallGasThresholdOptions): bigint {
  const m = requireMinCallGas(minCallGas, "minCallGas");
  const settings = optionalRecord(options, "options", CALL_GAS_THRESHOLD_OPTIONS);
  const newAccount = settings["newAccount"];
  if (newAccount !== undefined && typeof newAccount !== "boolean") {
    throw new CodecError("options.newAccount must be a boolean");
  }
  const overhead = newAccount === true ? CALL_OVERHEAD_NEW_ACCOUNT : CALL_OVERHEAD;
  return BigInt(overhead) + m + (m - 1n) / 63n;
}

/**
 * A lower bound of the gas a batch of calls needs: the threshold of each call plus `perCallAccountOverhead`, summed,
 * plus `baseAccountOverhead`.
 * A call uses the new-account threshold when its `newAccount` flag or its entry in `options.newAccounts` is true.
 *
 * Both overheads default to zero, and with them the result covers the calls only: the account also spends gas to
 * read its state, parse the calldata and check the commitment before the first call, and that gas is not part of
 * `CALL_OVERHEAD`. Pass measured overheads to cover it. An overhead that is negative or not an integer is refused
 * with `CodecError`, and so is a batch of more than 255 calls.
 */
export function batchCallGasFloor(
  calls: readonly (Call & CallGasThresholdOptions)[],
  perCallAccountOverhead: UintLike = 0n,
  baseAccountOverhead: UintLike = 0n,
  options?: BatchCallGasFloorOptions,
): bigint {
  if (!Array.isArray(calls)) {
    throw new CodecError("calls must be an array");
  }
  if (calls.length > CALLS_MAX) {
    throw new CodecError(`calls must have at most ${CALLS_MAX} entries, got ${calls.length}`);
  }
  const settings = optionalRecord(options, "options", ["newAccounts"]);
  const prototype = Object.getPrototypeOf(settings);
  if ((prototype !== Object.prototype && prototype !== null) || Reflect.ownKeys(settings).some((key) => key !== "newAccounts")) {
    throw new CodecError("options must be a plain object containing only newAccounts");
  }
  const newAccounts = settings["newAccounts"];
  if (Object.hasOwn(settings, "newAccounts") &&
    (!Array.isArray(newAccounts) || newAccounts.length !== calls.length ||
      Array.from(newAccounts).some((value) => typeof value !== "boolean"))) {
    throw new CodecError("options.newAccounts must contain one boolean per call");
  }
  const flags = newAccounts as readonly boolean[] | undefined;
  const perCall = toUint(perCallAccountOverhead, OVERHEAD_BITS, "perCallAccountOverhead");
  let total = toUint(baseAccountOverhead, OVERHEAD_BITS, "baseAccountOverhead");
  for (const [index, call] of calls.entries()) {
    const fields = requireRecord(call, `calls[${index}]`);
    const newAccount = fields["newAccount"];
    if ("newAccount" in fields && typeof newAccount !== "boolean") {
      throw new CodecError(`calls[${index}].newAccount must be a boolean`);
    }
    const isNew = newAccount === true || flags?.[index] === true;
    const minCallGas = requireMinCallGas(fields["minCallGas"], `calls[${index}].minCallGas`);
    total += callGasThreshold(minCallGas, isNew ? { newAccount: true } : undefined) + perCall;
  }
  return total;
}

/** The call that `estimateSignedCallGas` simulates. `from` is the account that will make the call. */
export interface SimulatedCall {
  readonly from?: BytesLike;
  readonly to: BytesLike;
  readonly value?: UintLike;
  readonly data?: BytesLike;
}

/** The bounds of the search of `estimateSignedCallGas`. */
export interface EstimateSignedCallGasOptions {
  /** The least gas the search may answer. It defaults to 1. */
  readonly minGas?: UintLike;
  /**
   * The gas at which the call is known to succeed: the upper bound of the search. Without it the bound is the
   * answer of `eth_estimateGas`.
   */
  readonly maxGas?: UintLike;
  /** Gas added to the result of the search. It defaults to 0. */
  readonly safetyMarginGas?: UintLike;
  /** The block the call is simulated on. It defaults to `latest`. */
  readonly blockTag?: string;
}

const SIMULATED_CALL_FIELDS = ["from", "to", "value", "data"] as const;
const ESTIMATE_OPTIONS = ["minGas", "maxGas", "safetyMarginGas", "blockTag"] as const;

function requireGasBound(value: unknown, name: string): bigint {
  const gas = toUint(value, 32, name);
  if (gas === 0n) {
    throw new CodecError(`${name} must be at least 1`);
  }
  return gas;
}

/**
 * The gas budget to sign for a call: the least gas limit at which `eth_call` runs the call without reverting or
 * running out of gas, plus `options.safetyMarginGas`.
 *
 * The search is a bisection over explicit `eth_call` requests, each with its own `gas`. It starts from a gas at
 * which the call is seen to succeed: `options.maxGas`, or else the answer of `eth_estimateGas`, replaced by
 * `2 ** 32 - 1` when the call fails at that answer. It ends on two consecutive gas values, the lower one seen to
 * fail and the upper one seen to succeed, and it never multiplies a measured `gasUsed`. A probe counts as failed
 * whatever makes the request fail, so a transient failure of the provider can raise the result and never lowers
 * it. The search assumes what every gas estimation assumes: a call that succeeds with some gas succeeds with more.
 *
 * The result bounds the gas of a whole simulated transaction, which includes its intrinsic gas, so it is an upper
 * bound of the gas the call needs as an inner call of the account. It is an integer from 1 to `2 ** 32 - 1`, the
 * range of `minCallGas`; a result outside it is refused with `CodecError`.
 *
 * `provider`, `call` and `options` must be objects: `null`, an array or an unknown option is refused, and only an
 * `options` that is `undefined` takes the defaults. A field of `call` that `SimulatedCall` does not have, such as
 * `calldata`, `input` or `gas`, is refused with `CodecError`: a misspelt field is never a call simulated without it.
 * A call that does not succeed at the upper bound is refused with `GlauxError`.
 */
export async function estimateSignedCallGas(
  provider: Eip1193Provider,
  call: SimulatedCall,
  options?: EstimateSignedCallGasOptions,
): Promise<bigint> {
  const rpc = requireProvider(provider);
  const fields = requireRecord(call, "call");
  requireKnownFields(fields, SIMULATED_CALL_FIELDS, "call", "SimulatedCall");
  const settings = optionalRecord(options, "options", ESTIMATE_OPTIONS);

  const transaction: Record<string, string> = { to: toHex(fields["to"], "call.to", ADDRESS_LENGTH) };
  if (fields["from"] !== undefined) {
    transaction["from"] = toHex(fields["from"], "call.from", ADDRESS_LENGTH);
  }
  if (fields["value"] !== undefined) {
    transaction["value"] = toQuantity(toUint(fields["value"], 256, "call.value"));
  }
  if (fields["data"] !== undefined) {
    transaction["data"] = toHex(fields["data"], "call.data");
  }

  const minGas = settings["minGas"] === undefined ? 1n : requireGasBound(settings["minGas"], "options.minGas");
  const maxGas =
    settings["maxGas"] === undefined ? undefined : requireGasBound(settings["maxGas"], "options.maxGas");
  const margin =
    settings["safetyMarginGas"] === undefined ? 0n : toUint(settings["safetyMarginGas"], 32, "options.safetyMarginGas");
  const blockTag = requireBlockTag(settings["blockTag"]);
  if (maxGas !== undefined && minGas > maxGas) {
    throw new CodecError(`options.minGas (${minGas}) must be at most options.maxGas (${maxGas})`);
  }

  const succeedsWith = async (gas: bigint): Promise<boolean> =>
    (await tryEthCall(rpc, { ...transaction, gas: toQuantity(gas) }, blockTag)).ok;

  // `low` is a gas at which the call fails, or the gas below `minGas`; `high` is a gas at which it succeeds.
  let low = minGas - 1n;
  let high: bigint;
  if (maxGas !== undefined) {
    high = maxGas;
    if (!(await succeedsWith(high))) {
      throw new GlauxError(`the call does not succeed with options.maxGas (${high}) gas`);
    }
  } else {
    const estimate = rpcQuantity(await rpcRead(rpc, "eth_estimateGas", [transaction, blockTag]), "eth_estimateGas");
    if (estimate > MIN_CALL_GAS_MAX) {
      throw new CodecError(`eth_estimateGas answered ${estimate}, which is out of range for minCallGas`);
    }
    high = estimate < minGas ? minGas : estimate;
    if (!(await succeedsWith(high))) {
      low = high;
      high = MIN_CALL_GAS_MAX;
      if (!(await succeedsWith(high))) {
        throw new GlauxError(`the call does not succeed with ${high} gas`);
      }
    }
  }

  while (high - low > 1n) {
    const middle = low + (high - low) / 2n;
    if (await succeedsWith(middle)) {
      high = middle;
    } else {
      low = middle;
    }
  }

  const result = high + margin;
  if (result < 1n || result > MIN_CALL_GAS_MAX) {
    throw new CodecError(`the estimate ${result} is out of range for minCallGas`);
  }
  return result;
}
