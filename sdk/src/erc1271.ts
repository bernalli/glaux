// SPDX-License-Identifier: MIT

/**
 * ERC-1271 message signatures of the account.
 *
 * A message signature is `validUntil(5) || CurveOpening || CurveSig || CurveSig`: two current curve keys vote on
 * `GlauxMessage(chainId, hash, validUntil)`. It leaves no trace on chain and consumes no nonce, so it is an
 * authorization for as long as `validUntil` allows and must be shown to the user as one.
 *
 * `isValidSignature` answers `0x1626ba7e` for a valid signature and `0xffffffff` otherwise. The function is
 * `nonpayable` and not `view`, because a migrated account forwards it to its module by `DELEGATECALL`; it is still
 * meant to be read by `STATICCALL`, which is what `eth_call` does here. Nothing in this module sends a transaction.
 */

import {
  type Address,
  type BytesLike,
  type Hex,
  type Hex32,
  type UintLike,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  bytesToHex,
  concatBytes,
  hexToBytes,
  toBytes,
  toHex,
} from "./bytes.js";
import { encodeErc1271Signature } from "./codec/operations.js";
import type { CurveOpening, Encodable } from "./codec/primitives.js";
import { type StateWord, decodeStateWord } from "./commitment.js";
import { ABI_IS_VALID_SIGNATURE, ABI_STATE } from "./constants.js";
import { type Eip712Request, messageBallot } from "./digests.js";
import type { CurveSigner, Eip1193Provider } from "./signers/types.js";
import {
  type Mutable,
  abiBytesTail,
  abiUintWord,
  optionalRecord,
  matchesClone,
  pinBlockTag,
  readCode,
  requireBlockTag,
  requireChainId,
  requireKnownFields,
  requireProvider,
  resolveInitHash,
  requireQuorum,
  requireRecord,
  requireValidUntil,
  signSeat,
  tryEthCall,
} from "./support.js";

/** The value `isValidSignature` returns for a valid signature: its own selector. */
export const ERC1271_MAGIC: Hex = ABI_IS_VALID_SIGNATURE;
/** The value `isValidSignature` returns for a signature it refuses. */
export const ERC1271_INVALID: Hex = "0xffffffff";

const SELECTOR_LENGTH = 4;
/** Offset of the `bytes` argument in the arguments of `isValidSignature(bytes32,bytes)`. */
const SIGNATURE_OFFSET = 0x40;
/** The return word of a valid signature: the magic value, then twenty-eight zero bytes. */
const MAGIC_WORD: Hex32 = bytesToHex(
  concatBytes(hexToBytes(ERC1271_MAGIC), new Uint8Array(WORD_LENGTH - SELECTOR_LENGTH)),
);

/** The calldata of `isValidSignature(hash, signature)`, in the canonical ABI encoding. */
export function encodeIsValidSignatureCalldata(hash: BytesLike, signature: BytesLike): Hex {
  return bytesToHex(
    concatBytes(
      hexToBytes(ABI_IS_VALID_SIGNATURE),
      toBytes(hash, "hash", WORD_LENGTH),
      abiUintWord(SIGNATURE_OFFSET, "offset"),
      abiBytesTail(toBytes(signature, "signature"), "signature"),
    ),
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Signing.
// ---------------------------------------------------------------------------------------------------------------

/** What two current curve keys sign for a message. */
export interface SignErc1271MessageParams {
  /** The account that signs. */
  readonly account: BytesLike;
  /** The network the signature is for, at least 1. */
  readonly chainId: UintLike;
  /** The 32-byte hash of the message. */
  readonly hash: BytesLike;
  /** Expiry in seconds, a `uint40` that is not zero. */
  readonly validUntil: UintLike;
  /** The opening of the current configuration on the two voting seats. */
  readonly opening: Encodable<CurveOpening>;
  /** The signer of the key revealed at `opening.i0`. */
  readonly signer0: CurveSigner;
  /** The signer of the key revealed at `opening.i1`. */
  readonly signer1: CurveSigner;
}

/** A signed message. */
export interface SignedErc1271Message {
  readonly account: Address;
  readonly chainId: bigint;
  readonly hash: Hex32;
  readonly validUntil: bigint;
  /** The signature to give to `isValidSignature`. */
  readonly signature: Hex;
}

const SIGN_FIELDS = ["account", "chainId", "hash", "validUntil", "opening", "signer0", "signer1"] as const;

/**
 * Sign a message with two current curve keys of an account.
 *
 * Kinds 1 to 3 sign the vote digest of `messageBallot(account, chainId, hash, validUntil)`. A kind 4 signer signs
 * the readable `GlauxMessageVote` of its seat, in the EIP-712 domain of the account, which carries no `chainId`:
 * the network is a member of the struct. Each signature is verified before it is used.
 *
 * Refused before any key is used: `params` that is not an object or has an unknown field, a `chainId` of zero or a
 * `validUntil` out of range (`CodecError`), a `validUntil` of zero, two seats with the same key material and a
 * signer that does not hold the key of its seat (`SignerError`).
 */
export async function signErc1271Message(params: SignErc1271MessageParams): Promise<SignedErc1271Message> {
  const fields = requireRecord(params, "params");
  requireKnownFields(fields, SIGN_FIELDS, "params", "the parameters of signErc1271Message");
  const account = toHex(params.account, "params.account", ADDRESS_LENGTH);
  const chainId = requireChainId(params.chainId, "params.chainId");
  const hash = toHex(params.hash, "params.hash", WORD_LENGTH);
  const validUntil = requireValidUntil(params.validUntil, "params.validUntil");
  const { opening, signer0, signer1 } = requireQuorum(params.opening, params.signer0, params.signer1, "params");

  const ballot = messageBallot(account, chainId, hash, validUntil);
  const requestOf = (voterIndex: number, voterSlotHash: Hex32): Eip712Request => ({
    primaryType: "GlauxMessageVote",
    message: { chainId, hash, validUntil, voterIndex, voterSlotHash },
  });
  const sig0 = await signSeat(ballot, signer0, opening.key0, opening.i0, requestOf, "params.signer0");
  const sig1 = await signSeat(ballot, signer1, opening.key1, opening.i1, requestOf, "params.signer1");

  const signature = bytesToHex(encodeErc1271Signature({ validUntil, opening, sig0, sig1 }));
  return { account, chainId, hash, validUntil, signature };
}

// ---------------------------------------------------------------------------------------------------------------
// Verification through the account.
// ---------------------------------------------------------------------------------------------------------------

/** The block `verifyErc1271Onchain` reads. */
export interface VerifyErc1271Options {
  /** Pin a custom deployment family. Without a pin, the embedded candidate families are recognized. */
  readonly impl?: BytesLike;
  readonly initHash?: BytesLike;
  /** It defaults to `latest`. */
  readonly blockTag?: string;
  /**
   * The address that is set as `from` of the `eth_call`. An account that answers `isValidSignatureWithSender`
   * differently per caller sees this address as `msg.sender`. Without it the call carries no `from`.
   */
  readonly from?: BytesLike;
}

/** What an account answered about a message signature. */
export interface Erc1271Verification {
  /** True when the account returned exactly the magic word. */
  readonly valid: boolean;
  /** True when the account has code. */
  readonly deployed: boolean;
  /** `MODE_PQ` of the state word: the account is migrated and answers through its module, or refuses. */
  readonly modePq: boolean;
  /** `ANCHORED` of the state word. */
  readonly anchored: boolean;
  /** `UPGRADED` of the state word. */
  readonly upgraded: boolean;
  /** The first four bytes of the answer, when the account returned one word. */
  readonly magic?: Hex;
  /** The state word, when `state()` returned one. */
  readonly state?: StateWord;
  /** Why the signature is not valid. */
  readonly reason?: string;
}

const VERIFY_OPTIONS = ["blockTag", "from", "impl", "initHash"] as const;

/**
 * Ask an account whether a message signature is valid, by `eth_call`.
 *
 * It reads the code of the account, its state word and then `isValidSignature(hash, signature)` in a zero-value
 * `eth_call`: no transaction is sent. The signature is valid only when the account returns exactly one word equal
 * to `0x1626ba7e` followed by twenty-eight zero bytes. A revert, a failed request and an answer of any other length
 * are reported as invalid, never thrown.
 *
 * The three flags come from `state()`. They are `false` when the account has no code or does not answer `state()`
 * with one word. Under `modePq` the answer is the module's: the curve keys of the account sign nothing there.
 *
 * `options` must be an object when given: `null`, an array and an unknown option are refused with `CodecError`,
 * and so is an `options.from` that is not a 20-byte address.
 */
export async function verifyErc1271Onchain(
  provider: Eip1193Provider,
  account: BytesLike,
  hash: BytesLike,
  signature: BytesLike,
  options?: VerifyErc1271Options,
): Promise<Erc1271Verification> {
  const rpc = requireProvider(provider);
  const settings = optionalRecord(options, "options", VERIFY_OPTIONS);
  const tag = requireBlockTag(settings["blockTag"]);
  const target = toHex(account, "account", ADDRESS_LENGTH);
  const sender = settings["from"] === undefined ? undefined : toHex(settings["from"], "options.from", ADDRESS_LENGTH);
  const expected = resolveInitHash(settings.initHash, settings.impl, "options");
  const data = encodeIsValidSignatureCalldata(hash, signature);

  const blockTag = await pinBlockTag(rpc, tag);
  const code = await readCode(rpc, target, blockTag);
  if (code === "0x") {
    return verification(false, false, undefined, undefined, "NOT_DEPLOYED");
  }

  if (!matchesClone(code, expected)) return verification(false, true, undefined, undefined, "WRONG_CLONE");

  let state: StateWord | undefined;
  const stateAnswer = await tryEthCall(rpc, { to: target, data: ABI_STATE }, blockTag);
  if (stateAnswer.ok && stateAnswer.data.length === WORD_HEX_LENGTH) {
    state = decodeStateWord(stateAnswer.data);
  }

  const answer = await tryEthCall(
    rpc,
    { to: target, value: "0x0", data, ...(sender === undefined ? {} : { from: sender }) },
    blockTag,
  );
  if (!answer.ok) {
    return verification(false, true, state, undefined, "CALL_FAILED");
  }
  if (answer.data.length !== WORD_HEX_LENGTH) {
    return verification(false, true, state, undefined, "BAD_RETURN_LENGTH");
  }
  const magic = answer.data.substring(0, 2 + 2 * SELECTOR_LENGTH) as Hex;
  if (answer.data !== MAGIC_WORD) {
    return verification(false, true, state, magic, "NOT_MAGIC");
  }
  return verification(true, true, state, magic, undefined);
}

/** Length of the hex text of one word. */
const WORD_HEX_LENGTH = 2 + 2 * WORD_LENGTH;

function verification(
  valid: boolean,
  deployed: boolean,
  state: StateWord | undefined,
  magic: Hex | undefined,
  reason: string | undefined,
): Erc1271Verification {
  const result: Mutable<Erc1271Verification> = {
    valid,
    deployed,
    modePq: state?.modePq === true,
    anchored: state?.anchored === true,
    upgraded: state?.upgraded === true,
  };
  if (state !== undefined) {
    result.state = state;
  }
  if (magic !== undefined) {
    result.magic = magic;
  }
  if (reason !== undefined) {
    result.reason = reason;
  }
  return result;
}
