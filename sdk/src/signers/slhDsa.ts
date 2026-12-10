// SPDX-License-Identifier: MIT

/**
 * SLH-DSA-SHA2-128s (FIPS 205, August 2024) and the PQ authority of the account.
 *
 * Key generation, signing and verification follow the FIPS 205 pseudocode (Algorithms 1 to 24) for the parameter set
 * SLH-DSA-SHA2-128s, with the SHA2 instantiation of section 11.2.1 for security category 1. Addresses are kept in
 * the 22-byte compressed form ADRS^c of section 11.2, the only form the SHA2 hash functions absorb. Every function
 * gives the bytes of the reference oracle, `scripts/oracle/glaux_oracle/slh.py`.
 *
 *     sk = SK.seed || SK.prf || PK.seed || PK.root        64 bytes
 *     pk = PK.seed || PK.root                             32 bytes
 *     signature = R || SIG_FORS || SIG_HT                 16 + 2912 + 4928 = 7,856 bytes
 *
 * The account verifies in pure mode, with an empty context and no pre-hash, over the 32 bytes of a digest. The
 * pre-hash interface (Algorithms 23 and 25) is not implemented.
 *
 * The verifiers are predicates: they answer `false` for every malformed input and never throw. The signers refuse
 * malformed input with `CodecError` or `SignerError` before the key is used.
 */

import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha2";

import {
  type BytesLike,
  type Hex,
  type Hex32,
  type UintLike,
  WORD_LENGTH,
  bytesEqual,
  bytesToHex,
  concatBytes,
  toBytes,
  toHex,
  toUint,
  utf8ToBytes,
} from "../bytes.js";
import { type Encodable, type PqPair, type PqSig, SLH_SIG_LEN } from "../codec/primitives.js";
import { keyId as keyIdOf } from "../commitment.js";
import { PQ_SLOTS, SLH_PK_LEN, ZERO_WORD } from "../constants.js";
import { CodecError, GlauxError, SignerError } from "../errors.js";
import { type SlhCounterStore, type SlhSigner, InMemorySlhCounterStore } from "./types.js";

// ---------------------------------------------------------------------------------------------------------------
// Parameter set: FIPS 205 Table 2, row SLH-DSA-SHA2-128s.
// ---------------------------------------------------------------------------------------------------------------

/** The security parameter n: the length in bytes of a hash value, of a seed and of each half of a public key. */
export const SLH_N = 16;
/** Length of a secret key, `SK.seed || SK.prf || PK.seed || PK.root`. */
export const SLH_SK_LEN = 64;
/** Length of a key generation seed, `SK.seed || SK.prf || PK.seed`. */
export const SLH_SEED_LEN = 48;
/** Length of the randomness of a hedged signature, `opt_rand`. */
export const SLH_OPTRAND_LEN = 16;
/** Maximum length of a context string. */
export const SLH_MAX_CONTEXT_LEN = 255;

const N = SLH_N;
/** h: height of the hypertree. */
const H = 63;
/** d: number of XMSS layers. */
const D = 7;
/** h' = h / d: height of one XMSS tree. */
const HP = 9;
/** a: height of one FORS tree. */
const A = 12;
/** k: number of FORS trees. */
const K = 14;
/** lg_w: bits of one WOTS+ digit. */
const LG_W = 4;
/** m: length of the message digest H_msg. */
const M = 30;

/** w = 2^lg_w: length of a WOTS+ chain, plus one. */
const W = 1 << LG_W;
/** len_1 = ceil(8 n / lg_w): digits of the message. */
const LEN1 = 32;
/** len_2 (Algorithm 1): digits of the checksum, whose maximum is len_1 (w - 1) = 480. */
const LEN2 = 3;
/** len = len_1 + len_2: chains of one WOTS+ key. */
const LEN = LEN1 + LEN2;
/** Left shift that aligns the checksum on its len_2 digits: (8 - (len_2 lg_w) mod 8) mod 8. */
const CHECKSUM_SHIFT = 4;
/** ceil(len_2 lg_w / 8): bytes of the shifted checksum. */
const CHECKSUM_BYTES = 2;

const WOTS_SIG_BYTES = LEN * N;
const XMSS_SIG_BYTES = (LEN + HP) * N;
const FORS_TREE_BYTES = (A + 1) * N;
const SIG_FORS_BYTES = K * FORS_TREE_BYTES;
const SIG_HT_BYTES = D * XMSS_SIG_BYTES;
/** ceil(k a / 8): bytes of the digest that select the FORS leaves. */
const MD_BYTES = 21;
/** ceil((h - h') / 8): bytes of the digest that select the tree. */
const TREE_INDEX_BYTES = 7;
/** ceil(h' / 8): bytes of the digest that select the leaf. */
const LEAF_INDEX_BYTES = 2;
const TREE_INDEX_MASK = (1n << BigInt(H - HP)) - 1n;
const LEAF_INDEX_MASK = (1 << HP) - 1;

const SHA256_BLOCK_LEN = 64;
const SHA256_OUTPUT_LEN = 32;
const EMPTY = new Uint8Array(0);

// ---------------------------------------------------------------------------------------------------------------
// Compressed addresses (section 11.2, Table 3): layer(1) || tree(8) || type(1) || three 4-byte words.
// ---------------------------------------------------------------------------------------------------------------

const WOTS_HASH = 0;
const WOTS_PK = 1;
const TREE = 2;
const FORS_TREE = 3;
const FORS_ROOTS = 4;
const WOTS_PRF = 5;
const FORS_PRF = 6;

const ADRS_LEN = 22;
const ADRS_LAYER = 0;
const ADRS_TREE = 1;
const ADRS_TYPE = 9;
/** First word: the key pair address. It is zero padding in a TREE address. */
const ADRS_KEY_PAIR = 10;
/** Second word: the chain address of WOTS+. */
const ADRS_CHAIN = 14;
/** Second word: the tree height of XMSS and FORS. */
const ADRS_TREE_HEIGHT = 14;
/** Third word: the hash address of WOTS+. */
const ADRS_HASH = 18;
/** Third word: the tree index of XMSS and FORS. */
const ADRS_TREE_INDEX = 18;

/** Write a 4-byte big-endian word of an address. */
function setWord(adrs: Uint8Array, offset: number, value: number): void {
  adrs[offset] = (value >>> 24) & 0xff;
  adrs[offset + 1] = (value >>> 16) & 0xff;
  adrs[offset + 2] = (value >>> 8) & 0xff;
  adrs[offset + 3] = value & 0xff;
}

/** setTreeAddress: the low 8 bytes of the tree index, big-endian. */
function setTree(adrs: Uint8Array, tree: bigint): void {
  let rest = tree;
  for (let index = ADRS_TYPE - 1; index >= ADRS_TREE; index--) {
    adrs[index] = Number(rest & 0xffn);
    rest >>= 8n;
  }
}

/** setTypeAndClear: the type byte, then twelve zero bytes. */
function setTypeAndClear(adrs: Uint8Array, type: number): void {
  adrs[ADRS_TYPE] = type;
  adrs.fill(0, ADRS_KEY_PAIR);
}

/** A copy of `adrs` with another type and the same key pair address: the two other words are zero. */
function keyPairAddress(adrs: Uint8Array, type: number): Uint8Array {
  const out = new Uint8Array(adrs);
  setTypeAndClear(out, type);
  out.set(adrs.subarray(ADRS_KEY_PAIR, ADRS_CHAIN), ADRS_KEY_PAIR);
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// Hash functions of section 11.2.1 (SHA2, category 1).
// ---------------------------------------------------------------------------------------------------------------

/**
 * The part of a SHA-256 state this module uses.
 *
 * The library types `clone` through a self-referential generic: this is its shape, stated once.
 */
interface Sha256State {
  update(data: Uint8Array): Sha256State;
  digest(): Uint8Array;
  clone(): Sha256State;
}

/**
 * A SHA-256 state that has absorbed `PK.seed || toByte(0, 64 - n)`.
 *
 * That prefix is exactly one block and it starts every F, H, T_l and PRF of a key: it is compressed once here and
 * the state is cloned for each call.
 */
function seedState(pkSeed: Uint8Array): Sha256State {
  const block = new Uint8Array(SHA256_BLOCK_LEN);
  block.set(pkSeed);
  return sha256.create().update(block) as unknown as Sha256State;
}

/**
 * `Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRS^c || data))`: the shape F, T_l and PRF share.
 *
 * `data` is the message for F and T_l and SK.seed for PRF. The result is a view of the first n bytes of the digest.
 */
function tweak(seeded: Sha256State, adrs: Uint8Array, data: Uint8Array): Uint8Array {
  return seeded.clone().update(adrs).update(data).digest().subarray(0, N);
}

/** H: `tweak` over `left || right`, without joining them first. */
function tweakPair(seeded: Sha256State, adrs: Uint8Array, left: Uint8Array, right: Uint8Array): Uint8Array {
  return seeded.clone().update(adrs).update(left).update(right).digest().subarray(0, N);
}

/** `PRF_msg = Trunc_n(HMAC-SHA-256(SK.prf, opt_rand || M))`. */
function prfMsg(skPrf: Uint8Array, optRand: Uint8Array, message: Uint8Array): Uint8Array {
  return hmac.create(sha256, skPrf).update(optRand).update(message).digest().subarray(0, N);
}

/** `H_msg = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m)`. */
function hMsg(r: Uint8Array, pkSeed: Uint8Array, pkRoot: Uint8Array, message: Uint8Array): Uint8Array {
  const inner = sha256.create().update(r).update(pkSeed).update(pkRoot).update(message).digest();
  const seed = concatBytes(r, pkSeed, inner);
  const out = new Uint8Array(M);
  const counter = new Uint8Array(4);
  for (let offset = 0, block = 0; offset < M; offset += SHA256_OUTPUT_LEN, block++) {
    setWord(counter, 0, block);
    const mask = sha256.create().update(seed).update(counter).digest();
    out.set(mask.subarray(0, Math.min(SHA256_OUTPUT_LEN, M - offset)), offset);
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// Digits (section 4.4).
// ---------------------------------------------------------------------------------------------------------------

/** Algorithm 4 base_2b(X, b, out_len): the first `outLen` digits of `b` bits of `data`, big-endian. `b` <= 12. */
function base2b(data: Uint8Array, b: number, outLen: number): number[] {
  const digits: number[] = [];
  const mask = (1 << b) - 1;
  let inIndex = 0;
  let bits = 0;
  let total = 0;
  for (let out = 0; out < outLen; out++) {
    while (bits < b) {
      total = (total << 8) | (data[inIndex] as number);
      inIndex++;
      bits += 8;
    }
    bits -= b;
    digits.push((total >>> bits) & mask);
    // Only the bits not yet read are kept, so the accumulator stays below 2^20.
    total &= (1 << bits) - 1;
  }
  return digits;
}

// ---------------------------------------------------------------------------------------------------------------
// WOTS+ (section 5).
// ---------------------------------------------------------------------------------------------------------------

/**
 * Algorithm 5 chain: F iterated `steps` times from position `start`.
 *
 * `adrs` is a WOTS_HASH address with its key pair and chain set. Its hash address is left at the last position
 * hashed. The result is a new array.
 */
function chain(seeded: Sha256State, x: Uint8Array, start: number, steps: number, adrs: Uint8Array): Uint8Array {
  // One buffer holds ADRS^c || tmp for the whole chain: only the last byte of the address and tmp change.
  const block = new Uint8Array(ADRS_LEN + N);
  block.set(adrs.subarray(0, ADRS_HASH));
  block.set(x, ADRS_LEN);
  for (let position = start; position < start + steps; position++) {
    block[ADRS_LEN - 1] = position;
    block.set(seeded.clone().update(block).digest().subarray(0, N), ADRS_LEN);
  }
  if (steps > 0) {
    setWord(adrs, ADRS_HASH, start + steps - 1);
  }
  return new Uint8Array(block.subarray(ADRS_LEN));
}

/** Algorithms 7 and 8, lines 1 to 7: the len_1 digits of the message, then the len_2 digits of their checksum. */
function wotsDigits(message: Uint8Array): number[] {
  const digits = base2b(message, LG_W, LEN1);
  let checksum = 0;
  for (const digit of digits) {
    checksum += W - 1 - digit;
  }
  checksum <<= CHECKSUM_SHIFT;
  const checksumBytes = new Uint8Array(CHECKSUM_BYTES);
  checksumBytes[0] = (checksum >>> 8) & 0xff;
  checksumBytes[1] = checksum & 0xff;
  digits.push(...base2b(checksumBytes, LG_W, LEN2));
  return digits;
}

/** T_len over the ends of the len chains, at the WOTS_PK address of the key pair of `adrs`. */
function wotsCompress(seeded: Sha256State, adrs: Uint8Array, chainEnds: Uint8Array): Uint8Array {
  return tweak(seeded, keyPairAddress(adrs, WOTS_PK), chainEnds);
}

/** Algorithm 6 wots_pkGen. `adrs` is a WOTS_HASH address with its key pair set. */
function wotsPkGen(seeded: Sha256State, skSeed: Uint8Array, adrs: Uint8Array): Uint8Array {
  const skAdrs = keyPairAddress(adrs, WOTS_PRF);
  const chainEnds = new Uint8Array(WOTS_SIG_BYTES);
  for (let index = 0; index < LEN; index++) {
    setWord(skAdrs, ADRS_CHAIN, index);
    const secret = tweak(seeded, skAdrs, skSeed);
    setWord(adrs, ADRS_CHAIN, index);
    chainEnds.set(chain(seeded, secret, 0, W - 1, adrs), index * N);
  }
  return wotsCompress(seeded, adrs, chainEnds);
}

/** Algorithm 7 wots_sign. `adrs` is a WOTS_HASH address with its key pair set. */
function wotsSign(seeded: Sha256State, message: Uint8Array, skSeed: Uint8Array, adrs: Uint8Array): Uint8Array {
  const digits = wotsDigits(message);
  const skAdrs = keyPairAddress(adrs, WOTS_PRF);
  const signature = new Uint8Array(WOTS_SIG_BYTES);
  for (let index = 0; index < LEN; index++) {
    setWord(skAdrs, ADRS_CHAIN, index);
    const secret = tweak(seeded, skAdrs, skSeed);
    setWord(adrs, ADRS_CHAIN, index);
    signature.set(chain(seeded, secret, 0, digits[index] as number, adrs), index * N);
  }
  return signature;
}

/** Algorithm 8 wots_pkFromSig. `adrs` is a WOTS_HASH address with its key pair set. */
function wotsPkFromSig(
  seeded: Sha256State,
  signature: Uint8Array,
  message: Uint8Array,
  adrs: Uint8Array,
): Uint8Array {
  const digits = wotsDigits(message);
  const chainEnds = new Uint8Array(WOTS_SIG_BYTES);
  for (let index = 0; index < LEN; index++) {
    const digit = digits[index] as number;
    setWord(adrs, ADRS_CHAIN, index);
    const link = signature.subarray(index * N, (index + 1) * N);
    chainEnds.set(chain(seeded, link, digit, W - 1 - digit, adrs), index * N);
  }
  return wotsCompress(seeded, adrs, chainEnds);
}

// ---------------------------------------------------------------------------------------------------------------
// XMSS (section 6) and hypertree (section 7).
// ---------------------------------------------------------------------------------------------------------------

/** Algorithm 9 xmss_node: the root of the subtree of height `height` at position `index`. */
function xmssNode(
  seeded: Sha256State,
  skSeed: Uint8Array,
  index: number,
  height: number,
  adrs: Uint8Array,
): Uint8Array {
  if (height === 0) {
    setTypeAndClear(adrs, WOTS_HASH);
    setWord(adrs, ADRS_KEY_PAIR, index);
    return wotsPkGen(seeded, skSeed, adrs);
  }
  const left = xmssNode(seeded, skSeed, 2 * index, height - 1, adrs);
  const right = xmssNode(seeded, skSeed, 2 * index + 1, height - 1, adrs);
  setTypeAndClear(adrs, TREE);
  setWord(adrs, ADRS_TREE_HEIGHT, height);
  setWord(adrs, ADRS_TREE_INDEX, index);
  return tweakPair(seeded, adrs, left, right);
}

/** Algorithm 10 xmss_sign: the WOTS+ signature of leaf `leaf`, then its authentication path. */
function xmssSign(
  seeded: Sha256State,
  message: Uint8Array,
  skSeed: Uint8Array,
  leaf: number,
  adrs: Uint8Array,
): Uint8Array {
  const signature = new Uint8Array(XMSS_SIG_BYTES);
  for (let height = 0; height < HP; height++) {
    const sibling = (leaf >>> height) ^ 1;
    signature.set(xmssNode(seeded, skSeed, sibling, height, adrs), WOTS_SIG_BYTES + height * N);
  }
  setTypeAndClear(adrs, WOTS_HASH);
  setWord(adrs, ADRS_KEY_PAIR, leaf);
  signature.set(wotsSign(seeded, message, skSeed, adrs), 0);
  return signature;
}

/** Algorithm 11 xmss_pkFromSig: the candidate root of the XMSS tree. */
function xmssPkFromSig(
  seeded: Sha256State,
  leaf: number,
  signature: Uint8Array,
  message: Uint8Array,
  adrs: Uint8Array,
): Uint8Array {
  setTypeAndClear(adrs, WOTS_HASH);
  setWord(adrs, ADRS_KEY_PAIR, leaf);
  let node = wotsPkFromSig(seeded, signature.subarray(0, WOTS_SIG_BYTES), message, adrs);
  setTypeAndClear(adrs, TREE);
  for (let height = 0; height < HP; height++) {
    const sibling = signature.subarray(WOTS_SIG_BYTES + height * N, WOTS_SIG_BYTES + (height + 1) * N);
    setWord(adrs, ADRS_TREE_HEIGHT, height + 1);
    setWord(adrs, ADRS_TREE_INDEX, leaf >>> (height + 1));
    node =
      ((leaf >>> height) & 1) === 0
        ? tweakPair(seeded, adrs, node, sibling)
        : tweakPair(seeded, adrs, sibling, node);
  }
  return node;
}

/** Algorithm 12 ht_sign: d XMSS signatures, layer 0 first. */
function htSign(
  seeded: Sha256State,
  message: Uint8Array,
  skSeed: Uint8Array,
  idxTree: bigint,
  idxLeaf: number,
): Uint8Array {
  const adrs = new Uint8Array(ADRS_LEN);
  setTree(adrs, idxTree);
  const signature = new Uint8Array(SIG_HT_BYTES);
  let layerSignature = xmssSign(seeded, message, skSeed, idxLeaf, adrs);
  signature.set(layerSignature, 0);
  let root = xmssPkFromSig(seeded, idxLeaf, layerSignature, message, adrs);
  let tree = idxTree;
  for (let layer = 1; layer < D; layer++) {
    const leaf = Number(tree & BigInt(LEAF_INDEX_MASK));
    tree >>= BigInt(HP);
    adrs[ADRS_LAYER] = layer;
    setTree(adrs, tree);
    layerSignature = xmssSign(seeded, root, skSeed, leaf, adrs);
    signature.set(layerSignature, layer * XMSS_SIG_BYTES);
    if (layer < D - 1) {
      root = xmssPkFromSig(seeded, leaf, layerSignature, root, adrs);
    }
  }
  return signature;
}

/** Algorithm 13 ht_verify. */
function htVerify(
  seeded: Sha256State,
  message: Uint8Array,
  signature: Uint8Array,
  idxTree: bigint,
  idxLeaf: number,
  pkRoot: Uint8Array,
): boolean {
  const adrs = new Uint8Array(ADRS_LEN);
  setTree(adrs, idxTree);
  let node = xmssPkFromSig(seeded, idxLeaf, signature.subarray(0, XMSS_SIG_BYTES), message, adrs);
  let tree = idxTree;
  for (let layer = 1; layer < D; layer++) {
    const leaf = Number(tree & BigInt(LEAF_INDEX_MASK));
    tree >>= BigInt(HP);
    adrs[ADRS_LAYER] = layer;
    setTree(adrs, tree);
    const layerSignature = signature.subarray(layer * XMSS_SIG_BYTES, (layer + 1) * XMSS_SIG_BYTES);
    node = xmssPkFromSig(seeded, leaf, layerSignature, node, adrs);
  }
  return bytesEqual(node, pkRoot);
}

// ---------------------------------------------------------------------------------------------------------------
// FORS (section 8). `adrs` is a FORS_TREE address with its key pair set; leaves are numbered across the k trees.
// ---------------------------------------------------------------------------------------------------------------

/** Algorithm 14 fors_skGen: the secret value of leaf `index`. */
function forsSkGen(seeded: Sha256State, skSeed: Uint8Array, adrs: Uint8Array, index: number): Uint8Array {
  const skAdrs = keyPairAddress(adrs, FORS_PRF);
  setWord(skAdrs, ADRS_TREE_INDEX, index);
  return tweak(seeded, skAdrs, skSeed);
}

/** Algorithm 15 fors_node: the root of the subtree of height `height` at position `index`. */
function forsNode(
  seeded: Sha256State,
  skSeed: Uint8Array,
  index: number,
  height: number,
  adrs: Uint8Array,
): Uint8Array {
  if (height === 0) {
    const secret = forsSkGen(seeded, skSeed, adrs, index);
    setWord(adrs, ADRS_TREE_HEIGHT, 0);
    setWord(adrs, ADRS_TREE_INDEX, index);
    return tweak(seeded, adrs, secret);
  }
  const left = forsNode(seeded, skSeed, 2 * index, height - 1, adrs);
  const right = forsNode(seeded, skSeed, 2 * index + 1, height - 1, adrs);
  setWord(adrs, ADRS_TREE_HEIGHT, height);
  setWord(adrs, ADRS_TREE_INDEX, index);
  return tweakPair(seeded, adrs, left, right);
}

/** Algorithm 16 fors_sign: for each tree, the secret value of the selected leaf, then its authentication path. */
function forsSign(seeded: Sha256State, md: Uint8Array, skSeed: Uint8Array, adrs: Uint8Array): Uint8Array {
  const indices = base2b(md, A, K);
  const signature = new Uint8Array(SIG_FORS_BYTES);
  let offset = 0;
  for (let tree = 0; tree < K; tree++) {
    const selected = indices[tree] as number;
    signature.set(forsSkGen(seeded, skSeed, adrs, tree * (1 << A) + selected), offset);
    offset += N;
    for (let height = 0; height < A; height++) {
      const sibling = (selected >>> height) ^ 1;
      signature.set(forsNode(seeded, skSeed, tree * (1 << (A - height)) + sibling, height, adrs), offset);
      offset += N;
    }
  }
  return signature;
}

/** Algorithm 17 fors_pkFromSig: the candidate FORS public key. */
function forsPkFromSig(seeded: Sha256State, signature: Uint8Array, md: Uint8Array, adrs: Uint8Array): Uint8Array {
  const indices = base2b(md, A, K);
  const roots = new Uint8Array(K * N);
  for (let tree = 0; tree < K; tree++) {
    const selected = indices[tree] as number;
    const start = tree * FORS_TREE_BYTES;
    const leaf = tree * (1 << A) + selected;
    setWord(adrs, ADRS_TREE_HEIGHT, 0);
    setWord(adrs, ADRS_TREE_INDEX, leaf);
    let node = tweak(seeded, adrs, signature.subarray(start, start + N));
    for (let height = 0; height < A; height++) {
      const at = start + (height + 1) * N;
      const sibling = signature.subarray(at, at + N);
      setWord(adrs, ADRS_TREE_HEIGHT, height + 1);
      setWord(adrs, ADRS_TREE_INDEX, leaf >>> (height + 1));
      node =
        ((selected >>> height) & 1) === 0
          ? tweakPair(seeded, adrs, node, sibling)
          : tweakPair(seeded, adrs, sibling, node);
    }
    roots.set(node, tree * N);
  }
  return tweak(seeded, keyPairAddress(adrs, FORS_ROOTS), roots);
}

// ---------------------------------------------------------------------------------------------------------------
// Internal functions (section 9), on inputs whose lengths are already checked.
// ---------------------------------------------------------------------------------------------------------------

interface SplitDigest {
  readonly md: Uint8Array;
  readonly idxTree: bigint;
  readonly idxLeaf: number;
}

/** Algorithm 19, lines 6 to 10: the FORS message, the tree index (54 bits) and the leaf index (9 bits). */
function splitDigest(digest: Uint8Array): SplitDigest {
  const treeEnd = MD_BYTES + TREE_INDEX_BYTES;
  let tree = 0n;
  for (let index = MD_BYTES; index < treeEnd; index++) {
    tree = (tree << 8n) | BigInt(digest[index] as number);
  }
  let leaf = 0;
  for (let index = treeEnd; index < treeEnd + LEAF_INDEX_BYTES; index++) {
    leaf = (leaf << 8) | (digest[index] as number);
  }
  return { md: digest.subarray(0, MD_BYTES), idxTree: tree & TREE_INDEX_MASK, idxLeaf: leaf & LEAF_INDEX_MASK };
}

/** The FORS_TREE address of the leaf that signs a message. */
function forsAddress(idxTree: bigint, idxLeaf: number): Uint8Array {
  const adrs = new Uint8Array(ADRS_LEN);
  setTree(adrs, idxTree);
  setTypeAndClear(adrs, FORS_TREE);
  setWord(adrs, ADRS_KEY_PAIR, idxLeaf);
  return adrs;
}

/** Algorithm 18 slh_keygen_internal: the secret key of the seed `SK.seed || SK.prf || PK.seed`. */
export function deriveSlhSecretKey(seed: Uint8Array): Uint8Array {
  toBytes(seed, "seed", SLH_SEED_LEN);
  const skSeed = seed.subarray(0, N);
  const pkSeed = seed.subarray(2 * N, 3 * N);
  const adrs = new Uint8Array(ADRS_LEN);
  adrs[ADRS_LAYER] = D - 1;
  const pkRoot = xmssNode(seedState(pkSeed), skSeed, 0, HP, adrs);
  return concatBytes(seed, pkRoot);
}

/** Algorithm 19 slh_sign_internal. */
function signInternal(sk: Uint8Array, message: Uint8Array, optRand: Uint8Array): Uint8Array {
  const skSeed = sk.subarray(0, N);
  const skPrf = sk.subarray(N, 2 * N);
  const pkSeed = sk.subarray(2 * N, 3 * N);
  const pkRoot = sk.subarray(3 * N, 4 * N);
  const seeded = seedState(pkSeed);
  const r = prfMsg(skPrf, optRand, message);
  const { md, idxTree, idxLeaf } = splitDigest(hMsg(r, pkSeed, pkRoot, message));
  const adrs = forsAddress(idxTree, idxLeaf);
  const sigFors = forsSign(seeded, md, skSeed, adrs);
  const pkFors = forsPkFromSig(seeded, sigFors, md, adrs);
  const signature = new Uint8Array(SLH_SIG_LEN);
  signature.set(r, 0);
  signature.set(sigFors, N);
  signature.set(htSign(seeded, pkFors, skSeed, idxTree, idxLeaf), N + SIG_FORS_BYTES);
  return signature;
}

/** Algorithm 20 slh_verify_internal. */
function verifyInternal(pk: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  const pkSeed = pk.subarray(0, N);
  const pkRoot = pk.subarray(N, 2 * N);
  const seeded = seedState(pkSeed);
  const r = signature.subarray(0, N);
  const sigFors = signature.subarray(N, N + SIG_FORS_BYTES);
  const sigHt = signature.subarray(N + SIG_FORS_BYTES);
  const { md, idxTree, idxLeaf } = splitDigest(hMsg(r, pkSeed, pkRoot, message));
  const pkFors = forsPkFromSig(seeded, sigFors, md, forsAddress(idxTree, idxLeaf));
  return htVerify(seeded, pkFors, sigHt, idxTree, idxLeaf, pkRoot);
}

/** `M' = 0x00 || u8(|ctx|) || ctx || M`: the message of the pure interface (Algorithms 22 and 24). */
function pureMessage(context: Uint8Array, message: Uint8Array): Uint8Array {
  return concatBytes(Uint8Array.of(0x00, context.length), context, message);
}

// ---------------------------------------------------------------------------------------------------------------
// Randomness.
// ---------------------------------------------------------------------------------------------------------------

/** The part of the environment that gives randomness. */
interface CryptoGlobal {
  readonly crypto?: { getRandomValues?: (array: Uint8Array) => Uint8Array };
}

/** `length` bytes of the system randomness. */
function randomBytes(length: number): Uint8Array {
  const source = (globalThis as unknown as CryptoGlobal).crypto;
  if (source === undefined || source === null || typeof source.getRandomValues !== "function") {
    throw new SignerError("crypto.getRandomValues is not available: no randomness for SLH-DSA");
  }
  return source.getRandomValues(new Uint8Array(length));
}

// ---------------------------------------------------------------------------------------------------------------
// Keys.
// ---------------------------------------------------------------------------------------------------------------

/**
 * Generate an SLH-DSA-SHA2-128s key pair (Algorithm 18).
 *
 * `seed` is `SK.seed || SK.prf || PK.seed`, 48 bytes: the same seed always gives the same key pair. When it is
 * omitted, 48 bytes of the system randomness are used, and `SignerError` is thrown if there is none.
 *
 * `sk` is the 64-byte secret key, `pk` the 32-byte public value and `keyId` its fingerprint, `keyId(pk)`.
 */
export function slhKeygen(seed?: BytesLike): { readonly sk: Hex; readonly pk: Hex32; readonly keyId: Hex32 } {
  const material =
    seed === undefined ? randomBytes(SLH_SEED_LEN) : new Uint8Array(toBytes(seed, "seed", SLH_SEED_LEN));
  try {
    const sk = deriveSlhSecretKey(material);
    try {
      const pk = sk.subarray(SLH_SK_LEN - SLH_PK_LEN);
      return { sk: bytesToHex(sk), pk: bytesToHex(pk), keyId: keyIdOf(pk) };
    } finally {
      sk.fill(0);
    }
  } finally {
    material.fill(0);
  }
}

/**
 * The public value a secret key carries: its last 32 bytes, `PK.seed || PK.root`.
 *
 * Nothing is recomputed, so a secret key whose root was altered gives the altered value. `LocalSlhSigner` checks
 * the root against the seed when it is built.
 */
export function slhPublicKeyFromSecret(sk: BytesLike): Hex32 {
  const bytes = toBytes(sk, "sk", SLH_SK_LEN);
  return bytesToHex(bytes.subarray(SLH_SK_LEN - SLH_PK_LEN, SLH_SK_LEN));
}

// ---------------------------------------------------------------------------------------------------------------
// Signing and verification.
// ---------------------------------------------------------------------------------------------------------------

/**
 * How a signature is randomized, and the context of the pure interface.
 *
 * By default a signature is hedged: `opt_rand` is 16 bytes of the system randomness. `optRand` gives those 16 bytes
 * instead, as the test vectors do. `deterministic` uses `PK.seed`, so that one message always gives one signature.
 * `optRand` and `deterministic` together are refused.
 */
export interface SlhSignOptions {
  /** The context string of the pure interface, at most 255 bytes. Empty when omitted. */
  readonly context?: BytesLike;
  readonly optRand?: BytesLike;
  readonly deterministic?: boolean;
}

/** The `opt_rand` of a signature: the one given, `PK.seed` for a deterministic signature, else fresh randomness. */
function resolveOptRand(options: Omit<SlhSignOptions, "context"> | undefined, pkSeed: Uint8Array): Uint8Array {
  const deterministic = options?.deterministic === true;
  if (options?.optRand !== undefined) {
    if (deterministic) {
      throw new SignerError("optRand and deterministic are exclusive: a deterministic signature uses PK.seed");
    }
    return new Uint8Array(toBytes(options.optRand, "optRand", SLH_OPTRAND_LEN));
  }
  return deterministic ? pkSeed : randomBytes(SLH_OPTRAND_LEN);
}

/**
 * Sign `mPrime` as it is, with no domain byte and no context (Algorithm 19, the internal interface).
 *
 * This is the interface of the test vectors: sign application messages with `signSlhDsaSha2_128s`. The result is
 * a new array of 7,856 bytes.
 */
export function signSlhDsaSha2_128sInternal(
  sk: BytesLike,
  mPrime: BytesLike,
  options?: Omit<SlhSignOptions, "context">,
): Uint8Array {
  // `new Uint8Array` copies: `slice` of a Node `Buffer` is a view of the same memory.
  const secret = new Uint8Array(toBytes(sk, "sk", SLH_SK_LEN));
  try {
    const message = toBytes(mPrime, "mPrime");
    const optRand = resolveOptRand(options, secret.subarray(2 * N, 3 * N));
    try {
      return signInternal(secret, message, optRand);
    } finally {
      optRand.fill(0);
    }
  } finally {
    secret.fill(0);
  }
}

/**
 * Sign a message in pure mode (Algorithm 22): the signature is over `0x00 || u8(|ctx|) || ctx || message`.
 *
 * A context above 255 bytes is refused with `CodecError`. The result is a new array of 7,856 bytes.
 */
export function signSlhDsaSha2_128s(sk: BytesLike, message: BytesLike, options?: SlhSignOptions): Uint8Array {
  const body = toBytes(message, "message");
  const context = options?.context === undefined ? EMPTY : toBytes(options.context, "context");
  if (context.length > SLH_MAX_CONTEXT_LEN) {
    throw new CodecError(`context must be at most ${SLH_MAX_CONTEXT_LEN} bytes, got ${context.length}`);
  }
  // The context is consumed here: the internal interface reads the randomization options only.
  return signSlhDsaSha2_128sInternal(sk, pureMessage(context, body), options);
}

/**
 * True when `signature` is a valid signature of `mPrime` as it is under `pk` (Algorithm 20, the internal interface).
 *
 * It never throws: a public value that is not 32 bytes, a signature that is not 7,856 bytes and input that is not
 * bytes or canonical hex text all answer `false`.
 */
export function verifySlhDsaSha2_128sInternal(pk: BytesLike, mPrime: BytesLike, signature: BytesLike): boolean {
  try {
    const publicKey = toBytes(pk, "pk", SLH_PK_LEN);
    const sig = toBytes(signature, "signature", SLH_SIG_LEN);
    return verifyInternal(publicKey, toBytes(mPrime, "mPrime"), sig);
  } catch {
    return false;
  }
}

/**
 * True when `signature` is a valid pure-mode signature of `message` under `pk` with `context` (Algorithm 24).
 *
 * It never throws: a context above 255 bytes and whatever `verifySlhDsaSha2_128sInternal` rejects answer `false`.
 */
export function verifySlhDsaSha2_128s(
  pk: BytesLike,
  message: BytesLike,
  signature: BytesLike,
  context: BytesLike = new Uint8Array(0),
): boolean {
  try {
    const body = toBytes(message, "message");
    const ctx = toBytes(context, "context");
    if (ctx.length > SLH_MAX_CONTEXT_LEN) {
      return false;
    }
    return verifySlhDsaSha2_128sInternal(pk, pureMessage(ctx, body), signature);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// PQ authority (PD-04; specification sections 5.6 and 6.1).
// ---------------------------------------------------------------------------------------------------------------

/** A leg of the PQ authority whose shape and fingerprint hold: only its signature is left to verify. */
interface CheckedPqLeg {
  readonly pk: Uint8Array;
  readonly message: Uint8Array;
  readonly signature: Uint8Array;
}

/**
 * The bytes of the leg `sig` over the 32-byte `digest`, once everything but its signature is checked against the
 * fingerprint `expectedKeyId`.
 *
 * It never throws and never verifies a signature. It answers `undefined` for a digest or a fingerprint that is not
 * 32 bytes, the zero fingerprint, a leg that is not an object, a position outside 0 to 3, a public value that is
 * not 32 bytes or whose fingerprint is another one, and a signature that is not 7,856 bytes.
 */
function checkedPqLeg(
  digest: BytesLike,
  expectedKeyId: BytesLike,
  sig: Encodable<PqSig>,
): CheckedPqLeg | undefined {
  try {
    const message = toBytes(digest, "digest", WORD_LENGTH);
    const expected = toHex(expectedKeyId, "expectedKeyId", WORD_LENGTH);
    if (expected === ZERO_WORD) {
      return undefined;
    }
    if (typeof sig !== "object" || sig === null) {
      return undefined;
    }
    const index = Number(toUint(sig.index, 8, "sig.index"));
    if (!(index >= 0 && index < PQ_SLOTS)) {
      return undefined;
    }
    const pk = toBytes(sig.pk, "sig.pk", SLH_PK_LEN);
    if (keyIdOf(pk) !== expected) {
      return undefined;
    }
    const signature = toBytes(sig.sig, "sig.sig", SLH_SIG_LEN);
    return { pk, message, signature };
  } catch {
    return undefined;
  }
}

/**
 * True when `sig` is a valid signature of the 32-byte `digest` by the reserve key whose fingerprint is
 * `expectedKeyId`.
 *
 * The signature is checked in pure mode with an empty context, as the account does. It never throws: a digest or a
 * fingerprint that is not 32 bytes, the zero fingerprint, a position outside 0 to 3, a public value that is not 32
 * bytes or whose fingerprint is another one, and a signature that is not 7,856 bytes or does not verify all answer
 * `false`. The position is not compared with a PQ vector here: see `verifyPqPair`.
 */
export function verifyPqSig(digest: BytesLike, expectedKeyId: BytesLike, sig: Encodable<PqSig>): boolean {
  const leg = checkedPqLeg(digest, expectedKeyId, sig);
  return leg !== undefined && verifySlhDsaSha2_128s(leg.pk, leg.message, leg.signature);
}

/**
 * True when `pair` carries the authority of two reserve keys of the PQ vector `keyIds` over the 32-byte `digest`.
 *
 * That is exactly when the positions satisfy `0 <= a.index < b.index <= 3`, the fingerprints at those two positions
 * are nonzero and different, each public value has the fingerprint at its position, and both signatures verify in
 * pure mode with an empty context.
 *
 * It never throws. Everything else answers `false`, including a vector that is not four 32-byte words: a malformed
 * word fails the pair even at a position no signature uses.
 *
 * The shape and the fingerprint of both legs are checked before either signature is verified, so a second leg that
 * is malformed or belongs to another key costs no verification of the first.
 */
export function verifyPqPair(digest: BytesLike, keyIds: readonly BytesLike[], pair: Encodable<PqPair>): boolean {
  try {
    const message = toBytes(digest, "digest", WORD_LENGTH);
    const vector: unknown = keyIds;
    if (!Array.isArray(vector) || vector.length !== PQ_SLOTS) {
      return false;
    }
    const ids: Hex32[] = [];
    for (let position = 0; position < PQ_SLOTS; position++) {
      ids.push(toHex(vector[position], `keyIds[${position}]`, WORD_LENGTH));
    }
    if (typeof pair !== "object" || pair === null) {
      return false;
    }
    const { a, b } = pair;
    if (typeof a !== "object" || a === null || typeof b !== "object" || b === null) {
      return false;
    }
    const aIndex = Number(toUint(a.index, 8, "pair.a.index"));
    const bIndex = Number(toUint(b.index, 8, "pair.b.index"));
    if (!(aIndex >= 0 && aIndex < bIndex && bIndex < PQ_SLOTS)) {
      return false;
    }
    const expectedA = ids[aIndex];
    const expectedB = ids[bIndex];
    if (expectedA === undefined || expectedB === undefined) {
      return false;
    }
    if (expectedA === ZERO_WORD || expectedB === ZERO_WORD || expectedA === expectedB) {
      return false;
    }
    const legA = checkedPqLeg(message, expectedA, a);
    const legB = checkedPqLeg(message, expectedB, b);
    if (legA === undefined || legB === undefined) {
      return false;
    }
    return (
      verifySlhDsaSha2_128s(legA.pk, message, legA.signature) &&
      verifySlhDsaSha2_128s(legB.pk, message, legB.signature)
    );
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Signer.
// ---------------------------------------------------------------------------------------------------------------

export const PQ_HEALTHCHECK_CONTEXT = "glaux.healthcheck.v1";

/** How a `LocalSlhSigner` counts and randomizes its signatures. */
export interface LocalSlhSignerOptions {
  /** Where the count of the signatures of the key is kept. An `InMemorySlhCounterStore` when omitted. */
  readonly counterStore?: SlhCounterStore;
  /** Sign with `opt_rand = PK.seed` instead of fresh randomness. `false` when omitted. */
  readonly deterministic?: boolean;
  /** Recompute the root from the seed at construction and refuse a key that disagrees. `true` when omitted. */
  readonly verifySecretKey?: boolean;
}

/**
 * A signer that holds one SLH-DSA-SHA2-128s secret key of the PQ reserve in memory.
 *
 * It signs 32-byte digests in pure mode with an empty context, as the account verifies them, and its signatures are
 * hedged unless `deterministic` is set.
 *
 * Every signature is counted before it is made: `signDigest` waits for the counter store to persist the new count
 * and only then uses the key. A store that fails stops the signature, so a signature never exists without its
 * count.
 */
export class LocalSlhSigner implements SlhSigner {
  readonly pk: Hex32;
  readonly keyId: Hex32;
  readonly #sk: Uint8Array;
  readonly #counterStore: SlhCounterStore;
  readonly #deterministic: boolean;

  constructor(sk: BytesLike, options: LocalSlhSignerOptions = {}) {
    if (typeof options !== "object" || options === null || Array.isArray(options)) {
      throw new SignerError("options must be an object");
    }
    // `new Uint8Array` copies: `slice` of a Node `Buffer` is a view of the same memory.
    this.#sk = new Uint8Array(toBytes(sk, "sk", SLH_SK_LEN));
    const pk = this.#sk.subarray(SLH_SK_LEN - SLH_PK_LEN, SLH_SK_LEN);
    this.pk = bytesToHex(pk);
    this.keyId = keyIdOf(pk);
    // Only an omitted store is replaced by the default one: `null` is a store that cannot count, and is refused.
    const counterStore = options.counterStore === undefined ? new InMemorySlhCounterStore() : options.counterStore;
    if (
      typeof counterStore !== "object" ||
      counterStore === null ||
      typeof counterStore.incrementAndPersist !== "function"
    ) {
      throw new SignerError("counterStore must implement incrementAndPersist");
    }
    this.#counterStore = counterStore;
    this.#deterministic = options.deterministic === true;
    if (options.verifySecretKey !== false && slhKeygen(this.#sk.subarray(0, SLH_SEED_LEN)).pk !== this.pk) {
      throw new SignerError("secret key pkRoot disagrees with seed");
    }
  }

  /**
   * Sign the 32-byte digest of a PQ family and return the 7,856-byte signature.
   *
   * The count of the key is incremented and persisted first. When the store throws or rejects, nothing is signed:
   * an error of the SDK is thrown again as it is, and any other one as the cause of a `SignerError`. A store that
   * returns anything but a count of at least one is treated as a store that failed.
   */
  async signDigest(digest: BytesLike): Promise<Hex> {
    return this.#sign(digest, EMPTY);
  }

  /** Sign a challenge in the fixed off-chain health-check context. */
  async signHealthcheck(challenge: BytesLike): Promise<Hex> {
    return this.#sign(challenge, utf8ToBytes(PQ_HEALTHCHECK_CONTEXT));
  }

  async #sign(digest: BytesLike, context: Uint8Array): Promise<Hex> {
    const message = new Uint8Array(toBytes(digest, "digest", WORD_LENGTH));
    let count: unknown;
    try {
      count = await this.#counterStore.incrementAndPersist(this.keyId);
    } catch (error) {
      if (error instanceof GlauxError) {
        throw error;
      }
      throw new SignerError("the signature counter could not be persisted: nothing was signed", { cause: error });
    }
    if (typeof count !== "bigint" || count < 1n) {
      throw new SignerError("the signature counter returned no count: nothing was signed");
    }
    const options = { context, deterministic: this.#deterministic };
    return bytesToHex(signSlhDsaSha2_128s(this.#sk, message, options));
  }

  /**
   * Sign a digest as the reserve key at position `index`, 0 to 3, and return the `PqSig` of that position.
   *
   * A position outside 0 to 3 is refused with `SignerError` before the counter is touched.
   */
  async signPqLeg(index: UintLike, digest: BytesLike): Promise<PqSig> {
    let position: number;
    try {
      position = Number(toUint(index, 8, "index"));
    } catch (error) {
      throw new SignerError(`index must be an integer from 0 to ${PQ_SLOTS - 1}`, { cause: error });
    }
    if (position >= PQ_SLOTS) {
      throw new SignerError(`index must be an integer from 0 to ${PQ_SLOTS - 1}, got ${position}`);
    }
    return { index: position, pk: this.pk, sig: await this.signDigest(digest) };
  }
}
