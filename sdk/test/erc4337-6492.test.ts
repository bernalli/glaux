// SPDX-License-Identifier: MIT

/**
 * Unit tests for gas helpers, ERC-4337 v0.7 operations and AA10 recovery, ERC-6492 counterfactual signatures,
 * ERC-1271 message verification, the write-before-sign anti-equivocation journal, and the copies the byte cursors
 * make of Node `Buffer` inputs.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address,
  type BirthSegment,
  type Call,
  type CurveKey,
  type CurveSigner,
  type Eip1193Provider,
  type Hex,
  type Hex32,
  type JournalEntryRecord,
  type JournalStore,
  type PackedUserOperation,
  ABI_IS_VALID_SIG_WITH_SIDE_EFFECTS,
  ABI_STATE,
  ANCHORED,
  ByteReader,
  ByteWriter,
  CALL_OVERHEAD,
  CodecError,
  CommitmentError,
  EMPTY_CODE_HASH,
  ENTRYPOINT,
  EPOCH_MAX,
  ERC1271_INVALID,
  ERC1271_MAGIC,
  ERC6492_MAGIC,
  EquivocationError,
  GlauxError,
  InMemoryJournalStore,
  checkUpgradeEpoch,
  upgradeDigest,
  KIND_SECP256K1_EIP712,
  LOCK,
  LOW64,
  MIN_CALL_GAS_MAX,
  MODE_PQ,
  P256RawSigner,
  RESERVED_BITS,
  ROTATED,
  Secp256k1Eip712Signer,
  Secp256k1RawSigner,
  SignerError,
  SlhAuthorizationJournal,
  UPDATE_NONCE_MAX,
  TESTNET_CANDIDATE_K1_MANIFEST,
  UPGRADED,
  WebAuthnP256Signer,
  ZERO_ADDRESS,
  ZERO_WORD,
  batchCallGasFloor,
  birthDigest,
  birthStructHash,
  buildGlauxErc6492Signature,
  buildGlauxInitCode,
  buildUserOperation,
  bytesToHex,
  bytesToUint,
  callGasThreshold,
  cloneRuntime,
  commitX,
  computeUserOpHash,
  concatBytes,
  create2Address,
  decodeExecute4337Calldata,
  decodeStateWord,
  decodeUserOpSignature,
  encodeIsValidSignatureCalldata,
  encodePackedUserOpForRpc,
  encodeUserOpForBundlerRpc,
  estimateSignedCallGas,
  guardBeforeSign,
  hashOpeningCommitment,
  hashPackedUserOperation,
  hexToBytes,
  initHash,
  isErc6492Signature,
  journalPositionKey,
  keyId,
  packAccountGasLimits,
  packGasFees,
  recoverFromAA10,
  signErc1271Message,
  signUserOperation,
  slhKeygen,
  uintToBytes,
  unpackAccountGasLimits,
  unpackGasFees,
  unwrapErc6492Signature,
  verifyErc1271Onchain,
  verifyErc6492Offchain,
  wrapErc6492Signature,
} from "../src/index.js";

// ---------------------------------------------------------------------------------------------------------------
// Deterministic keys, births, openings and mock EIP-1193 helpers.
// ---------------------------------------------------------------------------------------------------------------

const IMPL_ADDR = TESTNET_CANDIDATE_K1_MANIFEST.addresses.I;
const ENTRY_ADDR: Address = "0x2222222222222222222222222222222222222222";
const VALIDATOR_ADDR: Address = "0x3333333333333333333333333333333333333333";
const RECIPIENT_ADDR: Address = "0x4444444444444444444444444444444444444444";
const IMPL_INIT_HASH: Hex32 = initHash(IMPL_ADDR);
const CHAIN_ID = 84532n;
const NOW = 1_700_000_000n;
const VALID_UNTIL = NOW + 3_600n;

function seedBytes(tag: number): Uint8Array {
  const out = new Uint8Array(32);
  out[31] = tag;
  return out;
}

function p256Signer(tag: number): P256RawSigner {
  return new P256RawSigner(seedBytes(tag));
}

function webauthnSigner(tag: number): WebAuthnP256Signer {
  return new WebAuthnP256Signer(seedBytes(tag));
}

function secpRawSigner(tag: number): Secp256k1RawSigner {
  return new Secp256k1RawSigner(seedBytes(tag));
}

function secpEip712Signer(tag: number): Secp256k1Eip712Signer {
  return new Secp256k1Eip712Signer(seedBytes(tag));
}

interface FixtureAccount {
  readonly signers: readonly [CurveSigner, CurveSigner, CurveSigner, CurveSigner];
  readonly slotHashes: readonly [Hex32, Hex32, Hex32, Hex32];
  readonly commitment: Hex32;
  readonly account: Address;
  readonly birth: BirthSegment;
  readonly pqPk0: Hex32;
  readonly pqKeyIds: readonly [Hex32, Hex32, Hex32, Hex32];
}

async function signBirthCurveProof(signer: CurveSigner, c: Hex32, index: number, account: Address) {
  const sh = signer.slotHash;
  const shStruct = birthStructHash(c, index, sh);
  if (signer.kind === KIND_SECP256K1_EIP712) {
    return await signer.signProof(account, shStruct, {
      primaryType: "GlauxBirth",
      message: { config: c, index, subject: sh },
    });
  }
  const digest = birthDigest(account, c, index, sh);
  return await signer.signDigest(digest);
}

async function makeFixture(): Promise<FixtureAccount> {
  const s0 = p256Signer(11);
  const s1 = webauthnSigner(12);
  const s2 = secpRawSigner(13);
  const s3 = secpEip712Signer(14);
  const signers = [s0, s1, s2, s3] as const;
  const slotHashes = [s0.slotHash, s1.slotHash, s2.slotHash, s3.slotHash] as const;
  const keyIds = [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD] as const;

  const opening = {
    n: 4,
    slotHashes,
    pqEpoch: 0,
    keyIds,
    salt: ZERO_WORD,
  };
  const c = hashOpeningCommitment(opening);
  const account = create2Address(c, IMPL_INIT_HASH);

  const curveProofs = await Promise.all(
    signers.map(async (signer, index) => ({
      key: { kind: signer.kind, key: signer.key } satisfies CurveKey,
      sig: await signBirthCurveProof(signer, c, index, account),
    })),
  );
  const birth: BirthSegment = {
    opening,
    curveProofs,
    pqProofs: [],
  };

  const kp = slhKeygen(new Uint8Array(48).fill(0x5a));
  const pqPk0 = kp.pk;
  const pqKeyIds = [keyId(pqPk0), ZERO_WORD, ZERO_WORD, ZERO_WORD] as const;

  return { signers, slotHashes, commitment: c, account, birth, pqPk0, pqKeyIds };
}

function openingFor(fixture: FixtureAccount, i0: number, i1: number) {
  const signer0 = fixture.signers[i0] as CurveSigner;
  const signer1 = fixture.signers[i1] as CurveSigner;
  return {
    n: 4,
    i0,
    i1,
    key0: { kind: signer0.kind, key: signer0.key },
    key1: { kind: signer1.kind, key: signer1.key },
    slotHashes: fixture.slotHashes,
    x: commitX(ZERO_WORD, ZERO_WORD),
  };
}

function abiWordUint(value: bigint): Hex32 {
  return bytesToHex(uintToBytes(value, 32));
}

function abiWordBool(flag: boolean): Hex32 {
  return abiWordUint(flag ? 1n : 0n);
}

/** The high 192 bits of a commitment, where the state word keeps them: the low 64 bits are zero. */
function commitmentBits(commitment: Hex32): bigint {
  return bytesToUint(hexToBytes(commitment)) & ~LOW64;
}

/** The state word of an account initialized with `commitment`, as the account writes it, plus `flags`. */
function anchoredStateWord(commitment: Hex32, flags = 0n): Hex32 {
  return abiWordUint(commitmentBits(commitment) | ANCHORED | ROTATED | flags);
}

const CLONE_CODE: Hex = bytesToHex(cloneRuntime(IMPL_ADDR));

/** A provider that answers `eth_getCode` with `code` and `state()` with `stateWord`. */
function stateProvider(code: Hex, stateWord: Hex32): Eip1193Provider {
  return {
    async request({ method, params }) {
      if (method === "eth_getBlockByNumber") return { number: "0x42" };
      if (method === "eth_getCode") {
        return code;
      }
      if (method === "eth_call") {
        const tx = (params as readonly [{ data: Hex }])[0];
        if (tx.data === ABI_STATE) {
          return stateWord;
        }
      }
      throw new Error(`unexpected ${method}`);
    },
  };
}

// ---------------------------------------------------------------------------------------------------------------
// 1. gas.ts
// ---------------------------------------------------------------------------------------------------------------

describe("gas helpers", () => {
  it("matches the Solidity EIP-150 + CALL_OVERHEAD threshold at every boundary", () => {
    const cases = [1n, 2n, 63n, 64n, 65n, 126n, 127n, 128n, 25_000n, MIN_CALL_GAS_MAX];
    for (const m of cases) {
      const expected = BigInt(CALL_OVERHEAD) + m + (m - 1n) / 63n;
      assert.equal(callGasThreshold(m), expected);
    }
    assert.equal(callGasThreshold(1), BigInt(CALL_OVERHEAD) + 1n);
    assert.equal(callGasThreshold(64), BigInt(CALL_OVERHEAD) + 65n);
    assert.equal(callGasThreshold(65), BigInt(CALL_OVERHEAD) + 66n);
  });

  it("rejects out-of-range minCallGas values", () => {
    for (const bad of [0, 0n, -1n, MIN_CALL_GAS_MAX + 1n, 1.5, "not-a-number"]) {
      assert.throws(() => callGasThreshold(bad as never), CodecError);
    }
  });

  it("computes batchCallGasFloor and rejects malformed batches or overheads", () => {
    assert.equal(batchCallGasFloor([]), 0n);
    assert.equal(batchCallGasFloor([], 100n, 5_000n), 5_000n);
    const calls: Call[] = [
      { to: RECIPIENT_ADDR, value: 0n, minCallGas: 64n, data: "0x" },
      { to: RECIPIENT_ADDR, value: 1n, minCallGas: 127n, data: "0x1234" },
    ];
    const expected = callGasThreshold(64n) + 10n + callGasThreshold(127n) + 10n + 2_500n;
    assert.equal(batchCallGasFloor(calls, 10n, 2_500n), expected);
    assert.equal(batchCallGasFloor(calls, 10n, 2_500n, { newAccounts: [false, true] }), expected + 210_544n);
    const marked = [calls[0]!, { ...calls[1]!, newAccount: true }];
    assert.equal(batchCallGasFloor(marked, 10n, 2_500n, { newAccounts: [false, false] }), expected + 210_544n);
    for (const options of [null, [], new Date(), { extra: undefined }, { newAccounts: [true] },
      { newAccounts: [false, 1] }, { newAccounts: Array(2) }]) {
      assert.throws(() => batchCallGasFloor(calls, 0n, 0n, options as never), CodecError);
    }
    const invalid = [{ ...calls[1]!, newAccount: "true" }];
    assert.throws(() => batchCallGasFloor(invalid as never), CodecError);

    const tooMany: Call[] = Array.from({ length: 256 }, () => calls[0] as Call);
    assert.throws(() => batchCallGasFloor(tooMany), CodecError);
    assert.throws(() => batchCallGasFloor(calls, -1n), CodecError);
    assert.throws(() => batchCallGasFloor(calls, 0n, -1n), CodecError);
    assert.throws(() => batchCallGasFloor(null as never), CodecError);
  });

  it("finds the exact minimum gas via binary search without multipliers", async () => {
    const trueMinGas = 47_123n;
    const gasLimitsTried: bigint[] = [];
    const provider: Eip1193Provider = {
      async request({ method, params }) {
        const list = params as readonly unknown[];
        if (method === "eth_estimateGas") {
          return "0x20000"; // 131_072
        }
        if (method === "eth_call") {
          const tx = list[0] as { gas: string };
          const gas = BigInt(tx.gas);
          gasLimitsTried.push(gas);
          if (gas < trueMinGas) {
            throw new Error("out of gas");
          }
          return "0x";
        }
        throw new Error(`unexpected method ${method}`);
      },
    };

    const estimated = await estimateSignedCallGas(
      provider,
      { to: RECIPIENT_ADDR, value: 0n, data: "0x1234" },
      { safetyMarginGas: 500n },
    );
    assert.equal(estimated, trueMinGas + 500n);
    assert.ok(gasLimitsTried.length <= 20, `expected O(log N) calls, got ${gasLimitsTried.length}`);
    assert.ok(gasLimitsTried.includes(131_072n));

    // Also converges when eth_estimateGas is absent (explicit maxGas).
    const exactNoMargin = await estimateSignedCallGas(
      provider,
      { to: RECIPIENT_ADDR },
      { minGas: 40_000n, maxGas: 60_000n },
    );
    assert.equal(exactNoMargin, trueMinGas);
  });

  it("refuses invalid options, null, arrays and calls failing at maxGas", async () => {
    const failingProvider: Eip1193Provider = {
      async request() {
        throw new Error("revert");
      },
    };
    await assert.rejects(
      () => estimateSignedCallGas(failingProvider, { to: RECIPIENT_ADDR }, { maxGas: 100_000n }),
      GlauxError,
    );
    await assert.rejects(() => estimateSignedCallGas(null as never, { to: RECIPIENT_ADDR }), GlauxError);
    await assert.rejects(
      () => estimateSignedCallGas(failingProvider, { to: RECIPIENT_ADDR }, null as never),
      CodecError,
    );
    await assert.rejects(
      () => estimateSignedCallGas(failingProvider, { to: RECIPIENT_ADDR }, [] as never),
      CodecError,
    );
    await assert.rejects(
      () => estimateSignedCallGas(failingProvider, { to: RECIPIENT_ADDR }, { bogus: true } as never),
      CodecError,
    );
    await assert.rejects(
      () => estimateSignedCallGas(failingProvider, { to: RECIPIENT_ADDR }, { minGas: 500n, maxGas: 100n }),
      CodecError,
    );
  });

  it("refuses a field that SimulatedCall does not have before any request", async () => {
    let requests = 0;
    const provider: Eip1193Provider = {
      async request() {
        requests += 1;
        return "0x";
      },
    };
    const misspelt = [{ calldata: "0x12" }, { input: "0x12" }, { amount: 1n }, { gas: 21_000n }];
    for (const extra of misspelt) {
      await assert.rejects(
        () => estimateSignedCallGas(provider, { to: RECIPIENT_ADDR, ...extra } as never, { maxGas: 100_000n }),
        (error: unknown) => {
          assert.ok(error instanceof CodecError);
          assert.match(error.message, /is not a field of SimulatedCall/);
          return true;
        },
      );
    }
    assert.equal(requests, 0, "no request may be sent for a call with an unknown field");

    // The four fields of SimulatedCall are still accepted together.
    const estimated = await estimateSignedCallGas(
      provider,
      { from: RECIPIENT_ADDR, to: RECIPIENT_ADDR, value: 0n, data: "0x12" },
      { minGas: 7n, maxGas: 7n },
    );
    assert.equal(estimated, 7n);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// 2. erc4337.ts
// ---------------------------------------------------------------------------------------------------------------

describe("ERC-4337 operations and AA10 recovery", () => {
  it("packs and unpacks accountGasLimits and gasFees and rejects uint128 overflows", () => {
    const packedLimits = packAccountGasLimits(300_000n, 150_000n);
    assert.deepEqual(unpackAccountGasLimits(packedLimits), {
      verificationGasLimit: 300_000n,
      callGasLimit: 150_000n,
    });

    const packedFees = packGasFees(1_000_000_000n, 25_000_000_000n);
    assert.deepEqual(unpackGasFees(packedFees), {
      maxPriorityFeePerGas: 1_000_000_000n,
      maxFeePerGas: 25_000_000_000n,
    });

    const overUint128 = 1n << 128n;
    assert.throws(() => packAccountGasLimits(overUint128, 1n), CodecError);
    assert.throws(() => packGasFees(1n, overUint128), CodecError);
  });

  it("matches EntryPoint v0.7 getUserOpHash exactly", () => {
    const op: PackedUserOperation = {
      sender: RECIPIENT_ADDR,
      nonce: 42n,
      initCode: "0x1234",
      callData: "0xabcdef",
      accountGasLimits: packAccountGasLimits(250_000n, 120_000n),
      preVerificationGas: 50_000n,
      gasFees: packGasFees(1_000_000_000n, 10_000_000_000n),
      paymasterAndData: "0x",
      signature: "0x",
    };

    const structBytes = concatBytes(
      concatBytes(new Uint8Array(12), hexToBytes(op.sender)),
      uintToBytes(op.nonce, 32),
      keccak_256(hexToBytes(op.initCode)),
      keccak_256(hexToBytes(op.callData)),
      hexToBytes(op.accountGasLimits),
      uintToBytes(op.preVerificationGas, 32),
      hexToBytes(op.gasFees),
      keccak_256(hexToBytes(op.paymasterAndData)),
    );
    const expectedStructHash = bytesToHex(keccak_256(structBytes));
    assert.equal(hashPackedUserOperation(op), expectedStructHash);

    const expectedUserOpHash = bytesToHex(
      keccak_256(
        concatBytes(
          hexToBytes(expectedStructHash),
          concatBytes(new Uint8Array(12), hexToBytes(ENTRYPOINT)),
          uintToBytes(CHAIN_ID, 32),
        ),
      ),
    );
    assert.equal(computeUserOpHash(op, CHAIN_ID), expectedUserOpHash);
    assert.throws(() => computeUserOpHash(op, 0n), CodecError);
    assert.throws(() => computeUserOpHash(op, CHAIN_ID, ZERO_ADDRESS), CodecError);

    const rpc = encodePackedUserOpForRpc(op);
    assert.equal(rpc.nonce, "0x2a");
    assert.equal(rpc.preVerificationGas, "0xc350");
  });

  it("encodes the unpacked v0.7 bundler form with optional factory and paymaster fields", () => {
    const base: PackedUserOperation = {
      sender: RECIPIENT_ADDR,
      nonce: 42n,
      initCode: "0x",
      callData: "0xabcdef",
      accountGasLimits: packAccountGasLimits(250_000n, 120_000n),
      preVerificationGas: 50_000n,
      gasFees: packGasFees(1_000_000_000n, 10_000_000_000n),
      paymasterAndData: "0x",
      signature: "0x1234",
    };

    // A deployed account without a paymaster carries none of the optional keys.
    const deployed = encodeUserOpForBundlerRpc(base);
    assert.deepEqual(deployed, {
      sender: RECIPIENT_ADDR,
      nonce: "0x2a",
      callData: "0xabcdef",
      callGasLimit: "0x1d4c0",
      verificationGasLimit: "0x3d090",
      preVerificationGas: "0xc350",
      maxFeePerGas: "0x2540be400",
      maxPriorityFeePerGas: "0x3b9aca00",
      signature: "0x1234",
    });
    for (const key of ["factory", "factoryData", "paymaster", "paymasterVerificationGasLimit", "paymasterPostOpGasLimit", "paymasterData"]) {
      assert.equal(Object.hasOwn(deployed, key), false, key);
    }

    // `factory(20) || factoryData`, with and without factory data.
    const factoryOp = encodeUserOpForBundlerRpc({ ...base, initCode: `${ENTRY_ADDR}c0ffee` });
    assert.equal(factoryOp.factory, ENTRY_ADDR);
    assert.equal(factoryOp.factoryData, "0xc0ffee");
    assert.equal(Object.hasOwn(factoryOp, "paymaster"), false);
    const bareFactory = encodeUserOpForBundlerRpc({ ...base, initCode: ENTRY_ADDR });
    assert.equal(bareFactory.factory, ENTRY_ADDR);
    assert.equal(bareFactory.factoryData, "0x");

    // `paymaster(20) || verificationGasLimit(16) || postOpGasLimit(16) || paymasterData`.
    const pmHead = `${VALIDATOR_ADDR}${"00".repeat(15)}0a${"00".repeat(15)}0b` as Hex;
    const exact = encodeUserOpForBundlerRpc({ ...base, paymasterAndData: pmHead });
    assert.equal(exact.paymaster, VALIDATOR_ADDR);
    assert.equal(exact.paymasterVerificationGasLimit, "0xa");
    assert.equal(exact.paymasterPostOpGasLimit, "0xb");
    assert.equal(exact.paymasterData, "0x");
    assert.equal(Object.hasOwn(exact, "factory"), false);
    const withData = encodeUserOpForBundlerRpc({ ...base, initCode: `${ENTRY_ADDR}01`, paymasterAndData: `${pmHead}deadbeef` });
    assert.equal(withData.paymasterData, "0xdeadbeef");
    assert.equal(withData.factoryData, "0x01");

    // The packed encoder is unchanged.
    assert.equal(encodePackedUserOpForRpc(base).accountGasLimits, base.accountGasLimits);

    assert.throws(() => encodeUserOpForBundlerRpc({ ...base, initCode: `0x${"11".repeat(19)}` }), CodecError);
    assert.throws(() => encodeUserOpForBundlerRpc({ ...base, paymasterAndData: `0x${"11".repeat(51)}` }), CodecError);
  });

  it("refuses a user operation of an empty batch with no positive gas limit", () => {
    const params = {
      sender: RECIPIENT_ADDR,
      nonce: 0n,
      expectedConfig: ZERO_WORD,
      expectedUpdateNonce: 0n,
      calls: [] as Call[],
      verificationGasLimit: 400_000n,
      preVerificationGas: 50_000n,
      maxPriorityFeePerGas: 1n,
      maxFeePerGas: 2n,
    };
    assert.throws(() => buildUserOperation(params), CommitmentError);
    assert.throws(() => buildUserOperation({ ...params, callGasLimit: 0n }), CommitmentError);
    assert.throws(() => buildUserOperation({ ...params, callGasBuffer: 0n, baseAccountOverhead: 0n }), CommitmentError);

    assert.equal(buildUserOperation({ ...params, callGasLimit: 1n }).userOp.accountGasLimits, packAccountGasLimits(400_000n, 1n));
    assert.equal(buildUserOperation({ ...params, baseAccountOverhead: 21_000n }).callGasFloor, 21_000n);
    assert.equal(
      unpackAccountGasLimits(buildUserOperation({ ...params, callGasBuffer: 7n }).userOp.accountGasLimits).callGasLimit,
      7n,
    );
  });

  it("builds initCode only for m=0 births with empty accountCallData and refuses m>=1", async () => {
    const fixture = await makeFixture();
    const initCode = buildGlauxInitCode(ENTRY_ADDR, fixture.birth, fixture.account);
    assert.equal(initCode.slice(0, 42), ENTRY_ADDR);

    // Build initCode failure when birth has any PQ fingerprint.
    const badBirth = {
      ...fixture.birth,
      opening: {
        ...fixture.birth.opening,
        pqEpoch: 1,
        keyIds: fixture.pqKeyIds,
      },
    };
    assert.throws(() => buildGlauxInitCode(ENTRY_ADDR, badBirth), CommitmentError);
  });

  it("uses the newAccount flag of the call that was encoded when calls are accessor-backed", () => {
    const call: Call = { to: RECIPIENT_ADDR, value: 100n, minCallGas: 25_000n, data: "0x" };
    const marked = { ...call, newAccount: true };
    const params = {
      sender: RECIPIENT_ADDR,
      nonce: 0n,
      expectedConfig: ZERO_WORD,
      expectedUpdateNonce: 0n,
      verificationGasLimit: 400_000n,
      preVerificationGas: 50_000n,
      maxPriorityFeePerGas: 1n,
      maxFeePerGas: 2n,
    };

    let readCalls = false;
    const accessorParams = {
      ...params,
      get calls() {
        const calls = readCalls ? [call] : [marked];
        readCalls = true;
        return calls;
      },
    };
    let readCall = false;
    const accessorCalls = [marked];
    Object.defineProperty(accessorCalls, 0, {
      get() {
        const result = readCall ? call : marked;
        readCall = true;
        return result;
      },
    });

    // 250,000 + 25,000 + floor(24,999 / 63).
    assert.equal(buildUserOperation(accessorParams).callGasFloor, 275_396n);
    assert.equal(buildUserOperation({ ...params, calls: accessorCalls }).callGasFloor, 275_396n);
  });

  it("builds and signs UserOperations across all four curve kinds", async () => {
    const fixture = await makeFixture();
    const calls: Call[] = [{ to: RECIPIENT_ADDR, value: 100n, minCallGas: 25_000n, data: "0xdeadbeef" }];

    const params = {
      sender: fixture.account,
      nonce: 0n,
      expectedConfig: fixture.commitment,
      expectedUpdateNonce: 0n,
      calls,
      verificationGasLimit: 400_000n,
      preVerificationGas: 50_000n,
      maxPriorityFeePerGas: 1_000_000_000n,
      maxFeePerGas: 10_000_000_000n,
      entry: ENTRY_ADDR,
      birth: fixture.birth,
      initHash: IMPL_INIT_HASH,
      chainId: CHAIN_ID,
    };
    const built = buildUserOperation(params);

    assert.equal(built.callGasFloor, batchCallGasFloor(calls));
    const withNewAccount = buildUserOperation({ ...params, newAccounts: [true] });
    assert.equal(withNewAccount.callGasFloor - built.callGasFloor, 210_544n);
    assert.throws(
      () => buildUserOperation({ ...params, newAccounts: [true], callGasLimit: built.callGasFloor }),
      CommitmentError,
    );
    // A per-call newAccount flag is not lost when the calls are encoded: it raises the floor as newAccounts does.
    const markedCalls = calls.map((call) => ({ ...call, newAccount: true }));
    const withMarkedCall = buildUserOperation({ ...params, calls: markedCalls });
    assert.equal(withMarkedCall.callGasFloor, withNewAccount.callGasFloor);
    assert.equal(withMarkedCall.callGasFloor, batchCallGasFloor(markedCalls));
    assert.equal(withMarkedCall.userOp.callData, built.userOp.callData);
    assert.throws(
      () => buildUserOperation({ ...params, calls: markedCalls, callGasLimit: built.callGasFloor }),
      CommitmentError,
    );
    assert.throws(
      () => buildUserOperation({ ...params, calls: [{ ...calls[0]!, newAccount: 1 as unknown as boolean }] }),
      CodecError,
    );
    const decodedCd = decodeExecute4337Calldata(built.userOp.callData);
    assert.equal(decodedCd.expectedConfig, fixture.commitment);
    assert.equal(decodedCd.expectedUpdateNonce, 0);

    // Reject callGasLimit below floor.
    assert.throws(
      () =>
        buildUserOperation({
          sender: fixture.account,
          nonce: 0n,
          expectedConfig: fixture.commitment,
          expectedUpdateNonce: 0n,
          calls,
          verificationGasLimit: 400_000n,
          callGasLimit: built.callGasFloor - 1n,
          preVerificationGas: 50_000n,
          maxPriorityFeePerGas: 1_000_000_000n,
          maxFeePerGas: 10_000_000_000n,
        }),
      CommitmentError,
    );

    // Sign with pairs covering all 4 kinds: (0,1) P256Raw + WebAuthn, (2,3) SecpRaw + SecpEip712.
    for (const [i0, i1] of [
      [0, 1],
      [2, 3],
    ] as const) {
      const opening = openingFor(fixture, i0, i1);
      const signed = await signUserOperation({
        userOp: built.userOp,
        chainId: CHAIN_ID,
        validUntil: VALID_UNTIL,
        opening,
        signer0: fixture.signers[i0] as CurveSigner,
        signer1: fixture.signers[i1] as CurveSigner,
        birth: fixture.birth,
        initHash: IMPL_INIT_HASH,
      });
      assert.equal(signed.userOpHash, built.userOpHash);
      const decodedSig = decodeUserOpSignature(signed.signature);
      assert.equal(decodedSig.validUntil, VALID_UNTIL);
      assert.ok(decodedSig.birth !== undefined);
      assert.equal(decodedSig.opening.i0, i0);
      assert.equal(decodedSig.opening.i1, i1);
    }

    // Rejects validUntil === 0.
    const opening = openingFor(fixture, 0, 2);
    await assert.rejects(
      () =>
        signUserOperation({
          userOp: built.userOp,
          chainId: CHAIN_ID,
          validUntil: 0n,
          opening,
          signer0: fixture.signers[0],
          signer1: fixture.signers[2],
        }),
      SignerError,
    );
  });

  it("handles recoverFromAA10 across undeployed, deployed_unanchored, anchored, and blocked_state", async () => {
    const fixture = await makeFixture();
    const calls: Call[] = [{ to: RECIPIENT_ADDR, value: 0n, minCallGas: 10_000n, data: "0x" }];
    const built = buildUserOperation({
      sender: fixture.account,
      nonce: 0n,
      expectedConfig: fixture.commitment,
      expectedUpdateNonce: 0n,
      calls,
      verificationGasLimit: 300_000n,
      preVerificationGas: 40_000n,
      maxPriorityFeePerGas: 1n,
      maxFeePerGas: 2n,
      entry: ENTRY_ADDR,
      birth: fixture.birth,
      initHash: IMPL_INIT_HASH,
      chainId: CHAIN_ID,
    });
    const opening = openingFor(fixture, 0, 2);
    const signedWithoutSuffix = await signUserOperation({
      userOp: built.userOp,
      chainId: CHAIN_ID,
      validUntil: VALID_UNTIL,
      opening,
      signer0: fixture.signers[0],
      signer1: fixture.signers[2],
    });
    const signedWithSuffix = await signUserOperation({
      userOp: { ...built.userOp, initCode: "0x" },
      chainId: CHAIN_ID,
      validUntil: VALID_UNTIL,
      opening,
      signer0: fixture.signers[0],
      signer1: fixture.signers[2],
      birth: fixture.birth,
      initHash: IMPL_INIT_HASH,
    });

    // 1. undeployed
    const rUndeployed = await recoverFromAA10(
      stateProvider("0x", ZERO_WORD),
      fixture.account,
      signedWithoutSuffix.userOp,
    );
    assert.equal(rUndeployed.status, "undeployed");
    assert.equal(rUndeployed.requiresResign, false);
    assert.equal(rUndeployed.fallbackToNativeEntry, true);

    // 2. deployed_unanchored (clone deployed by someone else, state() == 0)
    const rUnanchored = await recoverFromAA10(
      stateProvider(CLONE_CODE, ZERO_WORD),
      fixture.account,
      signedWithoutSuffix.userOp,
      { impl: IMPL_ADDR },
    );
    assert.equal(rUnanchored.status, "deployed_unanchored");
    assert.equal(rUnanchored.userOp.initCode, "0x");
    assert.equal(rUnanchored.requiresResign, true);
    assert.ok(rUnanchored.birth !== undefined);
    assert.ok(decodeUserOpSignature(rUnanchored.userOp.signature).birth !== undefined);

    // 3. anchored (initialized account, no MODE_PQ/LOCK/UPGRADED): the word the account writes keeps the high
    // 192 bits of the commitment and sets ROTATED together with ANCHORED.
    const anchoredState = anchoredStateWord(fixture.commitment);
    const decodedAnchored = decodeStateWord(anchoredState);
    assert.equal(decodedAnchored.anchored, true);
    assert.equal(decodedAnchored.rotated, true);
    assert.equal(decodedAnchored.commitmentHigh, bytesToUint(hexToBytes(fixture.commitment)) >> 64n);
    assert.equal(decodedAnchored.nonce, 0n);
    assert.equal(decodedAnchored.updateNonce, 0);

    const rAnchored = await recoverFromAA10(
      stateProvider(CLONE_CODE, anchoredState),
      fixture.account,
      signedWithSuffix.userOp,
    );
    assert.equal(rAnchored.status, "anchored");
    assert.equal(rAnchored.userOp.initCode, "0x");
    assert.equal(rAnchored.requiresResign, true); // birth suffix removed
    assert.equal(decodeUserOpSignature(rAnchored.userOp.signature).birth, undefined);
    assert.equal(rAnchored.state?.rotated, true);
    assert.equal(rAnchored.state?.commitmentHigh, bytesToUint(hexToBytes(fixture.commitment)) >> 64n);

    // 4. blocked_state (MODE_PQ / LOCK / UPGRADED / RESERVED)
    for (const flag of [MODE_PQ, LOCK, UPGRADED, RESERVED_BITS]) {
      const blockedWord = anchoredStateWord(fixture.commitment, flag);
      const rBlocked = await recoverFromAA10(
        stateProvider(CLONE_CODE, blockedWord),
        fixture.account,
        signedWithSuffix.userOp,
      );
      assert.equal(rBlocked.status, "blocked_state");
      assert.equal(rBlocked.fallbackToNativeEntry, true);
      assert.equal(rBlocked.modePq, flag === MODE_PQ);
      assert.equal(rBlocked.locked, flag === LOCK);
      assert.equal(rBlocked.upgraded, flag === UPGRADED);
    }

    await assert.rejects(
      () =>
        recoverFromAA10(stateProvider("0x", ZERO_WORD), fixture.account, signedWithoutSuffix.userOp, null as never),
      CodecError,
    );
  });

  it("classifies ANCHORED without ROTATED as blocked_state: the account refuses its commitment", async () => {
    const fixture = await makeFixture();
    const built = buildUserOperation({
      sender: fixture.account,
      nonce: 0n,
      expectedConfig: fixture.commitment,
      expectedUpdateNonce: 0n,
      calls: [{ to: RECIPIENT_ADDR, value: 0n, minCallGas: 10_000n, data: "0x" }],
      verificationGasLimit: 300_000n,
      preVerificationGas: 40_000n,
      maxPriorityFeePerGas: 1n,
      maxFeePerGas: 2n,
      entry: ENTRY_ADDR,
      birth: fixture.birth,
      initHash: IMPL_INIT_HASH,
    });
    assert.notEqual(built.userOp.initCode, "0x");

    const unrotated = abiWordUint(commitmentBits(fixture.commitment) | ANCHORED);
    const recovered = await recoverFromAA10(stateProvider(CLONE_CODE, unrotated), fixture.account, built.userOp);
    assert.equal(recovered.status, "blocked_state");
    assert.equal(recovered.requiresResign, false);
    assert.equal(recovered.fallbackToNativeEntry, true);
    assert.deepEqual(recovered.userOp, built.userOp, "a blocked operation is returned as it is");
    assert.equal(recovered.state?.anchored, true);
    assert.equal(recovered.state?.rotated, false);
    assert.equal(recovered.modePq, false);
    assert.equal(recovered.locked, false);
    assert.equal(recovered.upgraded, false);

    // The same operation against the word the account writes is anchored.
    const rotated = await recoverFromAA10(
      stateProvider(CLONE_CODE, anchoredStateWord(fixture.commitment)),
      fixture.account,
      built.userOp,
    );
    assert.equal(rotated.status, "anchored");
    assert.equal(rotated.userOp.initCode, "0x");
    assert.equal(rotated.requiresResign, true);
  });

  it("refuses to sign with a birth a callData whose expectedUpdateNonce is not 0", async () => {
    const fixture = await makeFixture();
    // Built without birth, so that only signUserOperation can refuse the nonce.
    const built = buildUserOperation({
      sender: fixture.account,
      nonce: 0n,
      expectedConfig: fixture.commitment,
      expectedUpdateNonce: 1n,
      calls: [{ to: RECIPIENT_ADDR, value: 0n, minCallGas: 10_000n, data: "0x" }],
      verificationGasLimit: 300_000n,
      preVerificationGas: 40_000n,
      maxPriorityFeePerGas: 1n,
      maxFeePerGas: 2n,
    });
    assert.equal(decodeExecute4337Calldata(built.userOp.callData).expectedUpdateNonce, 1);

    const params = {
      userOp: built.userOp,
      chainId: CHAIN_ID,
      validUntil: VALID_UNTIL,
      opening: openingFor(fixture, 0, 2),
      signer0: fixture.signers[0],
      signer1: fixture.signers[2],
    };
    await assert.rejects(
      () => signUserOperation({ ...params, birth: fixture.birth, initHash: IMPL_INIT_HASH }),
      (error: unknown) => {
        assert.ok(error instanceof CommitmentError);
        assert.match(error.message, /expectedUpdateNonce must be 0 when signing with params\.birth/);
        return true;
      },
    );

    // Without birth the operation is one of an account that exists, whose nonce may be anything.
    const signed = await signUserOperation(params);
    assert.equal(decodeUserOpSignature(signed.signature).birth, undefined);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// 3. erc6492.ts & erc1271.ts
// ---------------------------------------------------------------------------------------------------------------

describe("ERC-6492 and ERC-1271", () => {
  it("wraps and strictly unwraps canonical ERC-6492 tuples and rejects malformed ABI", () => {
    const inner = "0xaabbccdd";
    const fc = "0x1122334455";
    const wrapped = wrapErc6492Signature(ENTRY_ADDR, fc, inner);
    assert.equal(isErc6492Signature(wrapped), true);
    assert.equal(isErc6492Signature("0x1234"), false);

    const unwrapped = unwrapErc6492Signature(wrapped);
    assert.equal(unwrapped.wrapped, true);
    if (unwrapped.wrapped) {
      assert.equal(unwrapped.factory, ENTRY_ADDR);
      assert.equal(unwrapped.factoryCalldata, fc);
      assert.equal(unwrapped.innerSignature, inner);
    }

    // Corrupt upper 12 zero bytes of factory address word.
    const dirtyBytes = new Uint8Array(hexToBytes(wrapped));
    dirtyBytes[0] = 0x01;
    assert.throws(() => unwrapErc6492Signature(dirtyBytes), CodecError);

    // Corrupt non-zero tail padding of factoryCalldata.
    const dirtyPad = new Uint8Array(hexToBytes(wrapped));
    dirtyPad[3 * 32 + 32 + 31] = 0xff;
    assert.throws(() => unwrapErc6492Signature(dirtyPad), CodecError);

    // Trailing extra bytes before magic.
    const withTrailing = concatBytes(
      hexToBytes(wrapped).subarray(0, hexToBytes(wrapped).length - 32),
      new Uint8Array(32),
      hexToBytes(ERC6492_MAGIC),
    );
    assert.throws(() => unwrapErc6492Signature(withTrailing), CodecError);
  });

  it("refuses m>=1 births in buildGlauxErc6492Signature", async () => {
    const fixture = await makeFixture();
    const msgHash = bytesToHex(keccak_256(new Uint8Array([1, 2, 3])));
    const opening = openingFor(fixture, 0, 1);
    const signed = await signErc1271Message({
      account: fixture.account,
      chainId: CHAIN_ID,
      hash: msgHash,
      validUntil: VALID_UNTIL,
      opening,
      signer0: fixture.signers[0],
      signer1: fixture.signers[1],
    });
    const sig6492 = buildGlauxErc6492Signature(ENTRY_ADDR, fixture.birth, signed.signature);
    assert.equal(isErc6492Signature(sig6492), true);

    const pqBirth = {
      ...fixture.birth,
      opening: { ...fixture.birth.opening, pqEpoch: 1, keyIds: fixture.pqKeyIds },
    };
    assert.throws(() => buildGlauxErc6492Signature(ENTRY_ADDR, pqBirth, signed.signature), CommitmentError);
  });

  it("verifies ERC-6492 via local counterfactual simulation, validator eth_call, and deployed ERC-1271", async () => {
    const fixture = await makeFixture();
    const msgHash = bytesToHex(keccak_256(new Uint8Array([9, 8, 7])));
    const opening = openingFor(fixture, 2, 3);
    const signed = await signErc1271Message({
      account: fixture.account,
      chainId: CHAIN_ID,
      hash: msgHash,
      validUntil: VALID_UNTIL,
      opening,
      signer0: fixture.signers[2],
      signer1: fixture.signers[3],
    });
    const sig6492 = buildGlauxErc6492Signature(ENTRY_ADDR, fixture.birth, signed.signature);

    // 1. Local counterfactual verification (no validatorAddress)
    let chainTs = NOW;
    let chainId = CHAIN_ID;
    const counterfactualProvider: Eip1193Provider = {
      async request({ method, params }) {
        if (method === "eth_getCode") {
          const [addr] = params as readonly [Address];
          return addr.toLowerCase() === ENTRY_ADDR ? "0x6000" : "0x";
        }
        if (method === "eth_chainId") {
          return `0x${chainId.toString(16)}`;
        }
        if (method === "eth_getBlockByNumber") {
          return { number: "0x42", timestamp: `0x${chainTs.toString(16)}` };
        }
        throw new Error(`unexpected ${method}`);
      },
    };

    const okLocal = await verifyErc6492Offchain(counterfactualProvider, fixture.account, msgHash, sig6492, {
      impl: IMPL_ADDR,
      entry: ENTRY_ADDR,
    });
    assert.equal(okLocal.valid, true);
    assert.equal(okLocal.deployed, false);
    assert.equal(okLocal.wrapped, true);
    assert.equal(okLocal.method, "local");
    const noEntry = await verifyErc6492Offchain(counterfactualProvider, fixture.account, msgHash, sig6492, {
      impl: IMPL_ADDR,
    });
    assert.equal(noEntry.valid, false);
    assert.equal(noEntry.reason, "ENTRY_REQUIRED");

    // The contract accepts validUntil >= block.timestamp: the last valid second is validUntil itself.
    const localOptions = { initHash: IMPL_INIT_HASH, entry: ENTRY_ADDR };
    chainTs = VALID_UNTIL - 1n;
    const beforeExpiry = await verifyErc6492Offchain(counterfactualProvider, fixture.account, msgHash, sig6492, localOptions);
    assert.equal(beforeExpiry.valid, true);
    chainTs = VALID_UNTIL;
    const atExpiry = await verifyErc6492Offchain(counterfactualProvider, fixture.account, msgHash, sig6492, localOptions);
    assert.equal(atExpiry.valid, true);
    chainTs = VALID_UNTIL + 1n;
    const expired = await verifyErc6492Offchain(counterfactualProvider, fixture.account, msgHash, sig6492, localOptions);
    assert.equal(expired.valid, false);
    assert.equal(expired.reason, "EXPIRED");

    // Wrong chainId
    chainTs = NOW;
    chainId = 1n;
    const wrongChain = await verifyErc6492Offchain(counterfactualProvider, fixture.account, msgHash, sig6492, {
      initHash: IMPL_INIT_HASH,
      entry: ENTRY_ADDR,
    });
    assert.equal(wrongChain.valid, false);
    assert.equal(wrongChain.reason, "BAD_SIGNATURE");
    chainId = CHAIN_ID;

    // 2. Validator path via eth_call (isValidSigWithSideEffects)
    let seenValidatorData = "";
    const validatorProvider: Eip1193Provider = {
      async request({ method, params }) {
        if (method === "eth_getBlockByNumber") return { number: "0x42" };
        if (method === "eth_getCode") {
          return "0x";
        }
        if (method === "eth_call") {
          const [tx] = params as readonly [{ to: Address; data: Hex; value?: string }];
          assert.equal(tx.to, VALIDATOR_ADDR);
          assert.equal(tx.value, "0x0");
          seenValidatorData = tx.data;
          return abiWordBool(true);
        }
        throw new Error(`unexpected ${method}`);
      },
    };
    const okValidator = await verifyErc6492Offchain(validatorProvider, fixture.account, msgHash, sig6492, {
      validatorAddress: VALIDATOR_ADDR,
    });
    assert.equal(okValidator.valid, true);
    assert.equal(okValidator.method, "validator");
    assert.equal(seenValidatorData.slice(0, 10), ABI_IS_VALID_SIG_WITH_SIDE_EFFECTS);

    // 3. Already deployed -> skips factory and uses ERC-1271 zero-value eth_call
    const callsSeen: Address[] = [];
    const deployedStateWord = anchoredStateWord(fixture.commitment);
    assert.equal(decodeStateWord(deployedStateWord).rotated, true);
    assert.equal(
      decodeStateWord(deployedStateWord).commitmentHigh,
      bytesToUint(hexToBytes(fixture.commitment)) >> 64n,
    );
    const deployedProvider: Eip1193Provider = {
      async request({ method, params }) {
        if (method === "eth_getBlockByNumber") return { number: "0x42" };
        if (method === "eth_getCode") {
          return CLONE_CODE;
        }
        if (method === "eth_call") {
          const [tx] = params as readonly [{ to: Address; data: Hex; value?: string }];
          callsSeen.push(tx.to);
          if (tx.data === ABI_STATE) {
            return deployedStateWord;
          }
          assert.equal(tx.value, "0x0");
          assert.equal(tx.data, encodeIsValidSignatureCalldata(msgHash, signed.signature));
          return `${ERC1271_MAGIC}${"00".repeat(28)}`;
        }
        throw new Error(`unexpected ${method}`);
      },
    };
    const okDeployed = await verifyErc6492Offchain(deployedProvider, fixture.account, msgHash, sig6492);
    assert.equal(okDeployed.valid, true);
    assert.equal(okDeployed.deployed, true);
    assert.equal(okDeployed.method, "erc1271");
    assert.ok(!callsSeen.includes(ENTRY_ADDR));
    assert.equal(okDeployed.erc1271?.state?.rotated, true);

    const uninitializedProvider: Eip1193Provider = {
      async request(req) {
        if (req.method === "eth_getCode" && req.params?.[0] === fixture.account) {
          return bytesToHex(cloneRuntime(IMPL_ADDR));
        }
        if (req.method === "eth_call") {
          const [tx] = req.params as readonly [{ to: Address; data: Hex }];
          if (tx.to === VALIDATOR_ADDR) return abiWordBool(true);
          return ZERO_WORD;
        }
        return counterfactualProvider.request(req);
      },
    };
    for (const options of [{ impl: IMPL_ADDR, entry: ENTRY_ADDR }, { validatorAddress: VALIDATOR_ADDR }]) {
      const verified = await verifyErc6492Offchain(uninitializedProvider, fixture.account, msgHash, sig6492, options);
      assert.equal(verified.valid, true);
      assert.equal(verified.deployed, true);
      assert.equal(verified.method, "impl" in options ? "local" : "validator");
    }
    // Without options.entry the local path of a deployed, uninitialized clone is refused, and still reports its code.
    const uninitializedNoEntry = await verifyErc6492Offchain(uninitializedProvider, fixture.account, msgHash, sig6492, {
      impl: IMPL_ADDR,
    });
    assert.equal(uninitializedNoEntry.valid, false);
    assert.equal(uninitializedNoEntry.reason, "ENTRY_REQUIRED");
    assert.equal(uninitializedNoEntry.method, "local");
    assert.equal(uninitializedNoEntry.deployed, true);
  });

  it("signErc1271Message refuses a field that its parameters do not have", async () => {
    const fixture = await makeFixture();
    const params = {
      account: fixture.account,
      chainId: CHAIN_ID,
      hash: bytesToHex(keccak_256(new Uint8Array([4, 5, 6]))),
      validUntil: VALID_UNTIL,
      opening: openingFor(fixture, 0, 1),
      signer0: fixture.signers[0],
      signer1: fixture.signers[1],
    };
    const extras = [{ validuntil: VALID_UNTIL }, { birth: fixture.birth }, { entryPoint: ENTRYPOINT }];
    for (const extra of extras) {
      await assert.rejects(
        () => signErc1271Message({ ...params, ...extra } as never),
        (error: unknown) => {
          assert.ok(error instanceof CodecError);
          assert.match(error.message, /is not a field of the parameters of signErc1271Message/);
          return true;
        },
      );
    }

    const signed = await signErc1271Message(params);
    assert.equal(signed.validUntil, VALID_UNTIL);
    assert.equal(signed.account, fixture.account);
  });

  it("buildGlauxErc6492Signature refuses a nonzero birth salt and an inner signature with no expiry", async () => {
    const fixture = await makeFixture();
    const signed = await signErc1271Message({
      account: fixture.account,
      chainId: CHAIN_ID,
      hash: bytesToHex(keccak_256(new Uint8Array([1, 2, 3]))),
      validUntil: VALID_UNTIL,
      opening: openingFor(fixture, 0, 1),
      signer0: fixture.signers[0],
      signer1: fixture.signers[1],
    });

    // The birth is taken in its input form: a salt given as bytes is read, and refused when it is not zero.
    const saltedBirth = {
      ...fixture.birth,
      opening: { ...fixture.birth.opening, salt: new Uint8Array(32).fill(1) },
    };
    assert.throws(
      () => buildGlauxErc6492Signature(ENTRY_ADDR, saltedBirth, signed.signature),
      (error: unknown) => {
        assert.ok(error instanceof CommitmentError);
        assert.match(error.message, /birth\.opening\.salt must be zero/);
        return true;
      },
    );

    // `validUntil` is the first five bytes of the signature: zero is grammatical, and the account refuses it.
    const noExpiry = `0x${"00".repeat(5)}${signed.signature.slice(12)}` as Hex;
    assert.equal(noExpiry.length, signed.signature.length);
    assert.throws(() => buildGlauxErc6492Signature(ENTRY_ADDR, fixture.birth, noExpiry), SignerError);

    // The same birth with a zero salt given as bytes, and the signature as it was signed, are wrapped.
    const bytesBirth = {
      ...fixture.birth,
      opening: { ...fixture.birth.opening, salt: new Uint8Array(32) },
    };
    assert.equal(
      buildGlauxErc6492Signature(ENTRY_ADDR, bytesBirth, signed.signature),
      buildGlauxErc6492Signature(ENTRY_ADDR, fixture.birth, signed.signature),
    );
  });

  it("verifyErc6492Offchain pins options.entry on the validator path and refuses contradictory options", async () => {
    const fixture = await makeFixture();
    const msgHash = bytesToHex(keccak_256(new Uint8Array([6, 4, 9, 2])));
    const signed = await signErc1271Message({
      account: fixture.account,
      chainId: CHAIN_ID,
      hash: msgHash,
      validUntil: VALID_UNTIL,
      opening: openingFor(fixture, 0, 1),
      signer0: fixture.signers[0],
      signer1: fixture.signers[1],
    });
    const sig6492 = buildGlauxErc6492Signature(ENTRY_ADDR, fixture.birth, signed.signature);

    // A validator that approves everything: only the pin can refuse.
    let validatorCalls = 0;
    const provider: Eip1193Provider = {
      async request({ method }) {
        if (method === "eth_getBlockByNumber") return { number: "0x42" };
        if (method === "eth_getCode") {
          return "0x";
        }
        if (method === "eth_call") {
          validatorCalls += 1;
          return abiWordBool(true);
        }
        throw new Error(`unexpected ${method}`);
      },
    };

    const mismatch = await verifyErc6492Offchain(provider, fixture.account, msgHash, sig6492, {
      validatorAddress: VALIDATOR_ADDR,
      entry: RECIPIENT_ADDR,
    });
    assert.equal(mismatch.valid, false);
    assert.equal(mismatch.method, "validator");
    assert.equal(mismatch.reason, "FACTORY_MISMATCH");
    assert.equal(validatorCalls, 0, "the validator must not be asked about another factory");

    const pinned = await verifyErc6492Offchain(provider, fixture.account, msgHash, sig6492, {
      validatorAddress: VALIDATOR_ADDR,
      entry: ENTRY_ADDR,
    });
    assert.equal(pinned.valid, true);
    assert.equal(pinned.method, "validator");
    assert.equal(validatorCalls, 1);

    // The local path keeps the pin.
    const localMismatch = await verifyErc6492Offchain(provider, fixture.account, msgHash, sig6492, {
      initHash: IMPL_INIT_HASH,
      entry: RECIPIENT_ADDR,
    });
    assert.equal(localMismatch.valid, false);
    assert.equal(localMismatch.method, "local");
    assert.equal(localMismatch.reason, "FACTORY_MISMATCH");

    // A validator together with a creation hash: one of the two would be ignored.
    const creationHashes: readonly { readonly initHash?: Hex32; readonly impl?: Address }[] = [
      { initHash: IMPL_INIT_HASH },
      { impl: IMPL_ADDR },
      { initHash: IMPL_INIT_HASH, impl: IMPL_ADDR },
    ];
    for (const creationHash of creationHashes) {
      await assert.rejects(
        () =>
          verifyErc6492Offchain(provider, fixture.account, msgHash, sig6492, {
            validatorAddress: VALIDATOR_ADDR,
            ...creationHash,
          }),
        (error: unknown) => {
          assert.ok(error instanceof CodecError);
          assert.match(error.message, /validatorAddress cannot be combined with options\.initHash or options\.impl/);
          return true;
        },
      );
    }
    assert.equal(validatorCalls, 1);
  });

  it("verifyErc1271Onchain reports MODE_PQ and rejects invalid magic or reverts safely", async () => {
    const fixture = await makeFixture();
    const msgHash = ZERO_WORD;
    const pqState = abiWordUint(ANCHORED | MODE_PQ);

    const provider = (answer: string | Error, stateWord = pqState): Eip1193Provider => ({
      async request({ method, params }) {
        if (method === "eth_getBlockByNumber") return { number: "0x42" };
        if (method === "eth_getCode") {
          return CLONE_CODE;
        }
        if (method === "eth_call") {
          const [tx] = params as readonly [{ data: Hex }];
          if (tx.data === ABI_STATE) {
            return stateWord;
          }
          if (answer instanceof Error) {
            throw answer;
          }
          return answer;
        }
        throw new Error(`unexpected ${method}`);
      },
    });

    const invalid = await verifyErc1271Onchain(
      provider(`${ERC1271_INVALID}${"00".repeat(28)}`),
      fixture.account,
      msgHash,
      "0x1234",
    );
    assert.equal(invalid.valid, false);
    assert.equal(invalid.modePq, true);
    assert.equal(invalid.anchored, true);
    assert.equal(invalid.magic, ERC1271_INVALID);

    const reverted = await verifyErc1271Onchain(provider(new Error("revert")), fixture.account, msgHash, "0x1234");
    assert.equal(reverted.valid, false);
    assert.equal(reverted.reason, "CALL_FAILED");
  });

  it("options.from sets eth_call.from for sender-aware accounts in ERC-1271 and ERC-6492 verification", async () => {
    const fixture = await makeFixture();
    const msgHash = bytesToHex(keccak_256(new Uint8Array([3, 1, 4, 1, 5])));
    const signed = await signErc1271Message({
      account: fixture.account,
      chainId: CHAIN_ID,
      hash: msgHash,
      validUntil: VALID_UNTIL,
      opening: openingFor(fixture, 0, 1),
      signer0: fixture.signers[0],
      signer1: fixture.signers[1],
    });
    const allowed: Address = "0x5555555555555555555555555555555555555555";
    const denied: Address = "0x6666666666666666666666666666666666666666";
    const stateWord = anchoredStateWord(fixture.commitment);
    const sawFrom: (string | undefined)[] = [];

    // The account answers the magic word only to `allowed`, as `msg.sender` of an `isValidSignatureWithSender` check.
    const senderAware: Eip1193Provider = {
      async request({ method, params }) {
        if (method === "eth_getBlockByNumber") return { number: "0x42" };
        if (method === "eth_getCode") return CLONE_CODE;
        if (method === "eth_call") {
          const [tx] = params as readonly [{ to: Address; data: Hex; from?: string }];
          if (tx.data === ABI_STATE) return stateWord;
          sawFrom.push(tx.from);
          return tx.from === allowed ? `${ERC1271_MAGIC}${"00".repeat(28)}` : `${ERC1271_INVALID}${"00".repeat(28)}`;
        }
        throw new Error(`unexpected ${method}`);
      },
    };

    const accepted = await verifyErc1271Onchain(senderAware, fixture.account, msgHash, signed.signature, { from: allowed });
    assert.equal(accepted.valid, true);
    const refused = await verifyErc1271Onchain(senderAware, fixture.account, msgHash, signed.signature, { from: denied });
    assert.equal(refused.valid, false);
    assert.equal(refused.reason, "NOT_MAGIC");
    const anonymous = await verifyErc1271Onchain(senderAware, fixture.account, msgHash, signed.signature);
    assert.equal(anonymous.valid, false);
    assert.deepEqual(sawFrom, [allowed, denied, undefined]);

    const deployedAccepted = await verifyErc6492Offchain(senderAware, fixture.account, msgHash, signed.signature, { from: allowed });
    assert.equal(deployedAccepted.valid, true);
    assert.equal(deployedAccepted.method, "erc1271");
    const deployedRefused = await verifyErc6492Offchain(senderAware, fixture.account, msgHash, signed.signature, { from: denied });
    assert.equal(deployedRefused.valid, false);
    assert.equal(deployedRefused.method, "erc1271");
    assert.equal(sawFrom.slice(3).join(","), [allowed, denied].join(","));

    // The validator path forwards `from` too.
    const sig6492 = buildGlauxErc6492Signature(ENTRY_ADDR, fixture.birth, signed.signature);
    let validatorFrom: string | undefined;
    const validatorProvider: Eip1193Provider = {
      async request({ method, params }) {
        if (method === "eth_getBlockByNumber") return { number: "0x42" };
        if (method === "eth_getCode") return "0x";
        if (method === "eth_call") {
          const [tx] = params as readonly [{ from?: string }];
          validatorFrom = tx.from;
          return abiWordBool(true);
        }
        throw new Error(`unexpected ${method}`);
      },
    };
    const viaValidator = await verifyErc6492Offchain(validatorProvider, fixture.account, msgHash, sig6492, {
      validatorAddress: VALIDATOR_ADDR,
      from: allowed,
    });
    assert.equal(viaValidator.valid, true);
    assert.equal(validatorFrom, allowed);

    for (const malformed of ["0x1234", "0x", ZERO_WORD] as const) {
      await assert.rejects(() => verifyErc1271Onchain(senderAware, fixture.account, msgHash, signed.signature, { from: malformed }), CodecError);
      await assert.rejects(() => verifyErc6492Offchain(senderAware, fixture.account, msgHash, signed.signature, { from: malformed }), CodecError);
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------
// 4. journal.ts
// ---------------------------------------------------------------------------------------------------------------

describe("write-before-sign anti-equivocation journal", () => {
  const ACCOUNT = RECIPIENT_ADDR;
  const ROOT_A = bytesToHex(new Uint8Array(32).fill(0xaa));
  const ROOT_B = bytesToHex(new Uint8Array(32).fill(0xbb));
  const PAYLOAD_1 = bytesToHex(new Uint8Array(32).fill(0x11));
  const PAYLOAD_2 = bytesToHex(new Uint8Array(32).fill(0x22));

  it("canonicalizes keys and enforces bounds across all four stateful scopes", async () => {
    const store = new InMemoryJournalStore();
    const records: readonly JournalEntryRecord[] = [
      { kind: "update", account: ACCOUNT, updateNonce: 1n, payloadHash: PAYLOAD_1 },
      { kind: "pqCert", account: ACCOUNT, oldPqRoot: ROOT_A, payloadHash: PAYLOAD_1 },
      { kind: "migra", account: ACCOUNT, pqRoot: ROOT_A, payloadHash: PAYLOAD_1 },
      { kind: "pqSetModule", account: ACCOUNT, pqRoot: ROOT_A, moduleEpoch: 3, payloadHash: PAYLOAD_1 },
    ];

    for (const rec of records) {
      let signedCalls = 0;
      const res = await guardBeforeSign(store, rec, async () => {
        signedCalls += 1;
        return "sig-ok";
      });
      assert.equal(res, "sig-ok");
      assert.equal(signedCalls, 1);

      // Idempotent retry with identical payloadHash in bytes/number form succeeds.
      const res2 = store.reserveOrVerify(rec);
      assert.equal(res2.status, "existing");
      assert.equal(store.get(res2.key), PAYLOAD_1);
    }
    assert.equal(store.size, 4);

    // Identical position via Uint8Array/number matches string key identically.
    assert.equal(
      journalPositionKey({ kind: "update", account: hexToBytes(ACCOUNT), updateNonce: 1, payloadHash: hexToBytes(PAYLOAD_1) })
        .key,
      journalPositionKey({ kind: "update", account: ACCOUNT, updateNonce: 1n, payloadHash: PAYLOAD_2 }).key,
    );

    // Different pqRoot or moduleEpoch gets an independent position.
    const diffEpoch = store.reserveOrVerify({
      kind: "pqSetModule",
      account: ACCOUNT,
      pqRoot: ROOT_A,
      moduleEpoch: 4,
      payloadHash: PAYLOAD_2,
    });
    assert.equal(diffEpoch.status, "reserved");

    // Bounds checks
    assert.throws(
      () => store.reserveOrVerify({ kind: "update", account: ACCOUNT, updateNonce: UPDATE_NONCE_MAX + 1n, payloadHash: PAYLOAD_1 }),
      CodecError,
    );
    assert.throws(
      () =>
        store.reserveOrVerify({
          kind: "pqSetModule",
          account: ACCOUNT,
          pqRoot: ROOT_A,
          moduleEpoch: EPOCH_MAX + 1n,
          payloadHash: PAYLOAD_1,
        }),
      CodecError,
    );
    assert.throws(
      () => store.reserveOrVerify({ kind: "migra", account: ACCOUNT, pqRoot: ROOT_B, payloadHash: "0x12" }),
      CodecError,
    );
  });

  it("never invokes signFn when EquivocationError triggers or store fails", async () => {
    const store = new InMemoryJournalStore();
    const positions: readonly [JournalEntryRecord, JournalEntryRecord][] = [
      [
        { kind: "update", account: ACCOUNT, updateNonce: 7, payloadHash: PAYLOAD_1 },
        { kind: "update", account: ACCOUNT, updateNonce: 7, payloadHash: PAYLOAD_2 },
      ],
      [
        { kind: "pqCert", account: ACCOUNT, oldPqRoot: ROOT_A, payloadHash: PAYLOAD_1 },
        { kind: "pqCert", account: ACCOUNT, oldPqRoot: ROOT_A, payloadHash: PAYLOAD_2 },
      ],
      [
        { kind: "migra", account: ACCOUNT, pqRoot: ROOT_A, payloadHash: PAYLOAD_1 },
        { kind: "migra", account: ACCOUNT, pqRoot: ROOT_A, payloadHash: PAYLOAD_2 },
      ],
      [
        { kind: "pqSetModule", account: ACCOUNT, pqRoot: ROOT_A, moduleEpoch: 2, payloadHash: PAYLOAD_1 },
        { kind: "pqSetModule", account: ACCOUNT, pqRoot: ROOT_A, moduleEpoch: 2, payloadHash: PAYLOAD_2 },
      ],
    ];

    for (const [first, conflicting] of positions) {
      await guardBeforeSign(store, first, () => "first-sig");

      let spyCalls = 0;
      await assert.rejects(
        () =>
          guardBeforeSign(store, conflicting, () => {
            spyCalls += 1;
            return "must-never-sign";
          }),
        EquivocationError,
      );
      assert.equal(spyCalls, 0, "signFn must never run when equivocation is detected");
    }

    // Faulty store returning a wrong payloadHash also aborts before signFn.
    let mismatchCalls = 0;
    const buggyStore: JournalStore = {
      reserveOrVerify(rec) {
        const pos = journalPositionKey(rec);
        return { status: "reserved", key: pos.key, payloadHash: PAYLOAD_2 };
      },
    };
    await assert.rejects(
      () =>
        guardBeforeSign(
          buggyStore,
          { kind: "update", account: ACCOUNT, updateNonce: 9, payloadHash: PAYLOAD_1 },
          () => {
            mismatchCalls += 1;
            return "nope";
          },
        ),
      EquivocationError,
    );
    assert.equal(mismatchCalls, 0);

    await assert.rejects(
      () =>
        guardBeforeSign(null as never, { kind: "update", account: ACCOUNT, updateNonce: 0, payloadHash: PAYLOAD_1 }, () => "x"),
      GlauxError,
    );
  });

  it("rethrows an SDK error of another module instance by its code and wraps any other store failure", async () => {
    const record: JournalEntryRecord = { kind: "update", account: ACCOUNT, updateNonce: 3, payloadHash: PAYLOAD_1 };
    let signCalls = 0;
    const signFn = (): string => {
      signCalls += 1;
      return "must-never-sign";
    };
    const throwingStore = (failure: unknown): JournalStore => ({
      reserveOrVerify() {
        throw failure;
      },
    });

    // What the EquivocationError of the other build of the package looks like from here: an Error with the code
    // of the class, which is not an instance of the GlauxError of this module.
    const foreign = Object.assign(new Error("the journal holds another payload for this position"), {
      name: "EquivocationError",
      code: "EQUIVOCATION",
    });
    assert.equal(foreign instanceof GlauxError, false);
    await assert.rejects(
      () => guardBeforeSign(throwingStore(foreign), record, signFn),
      (error: unknown) => {
        assert.equal(error, foreign, "the error of the store must reach the caller as it is");
        assert.equal((error as { readonly code?: unknown }).code, "EQUIVOCATION");
        return true;
      },
    );

    // An error of this module instance is still rethrown as it is.
    const local = new EquivocationError("the journal holds another payload for this position");
    await assert.rejects(
      () => guardBeforeSign(throwingStore(local), record, signFn),
      (error: unknown) => error === local,
    );

    // A code the SDK does not have, an Error with no code and a value that is not an Error are wrapped.
    const failures: readonly unknown[] = [
      Object.assign(new Error("no space left on device"), { code: "ENOSPC" }),
      Object.assign(new Error("numeric code"), { code: 7 }),
      new Error("offline"),
      { code: "EQUIVOCATION" },
    ];
    for (const failure of failures) {
      await assert.rejects(
        () => guardBeforeSign(throwingStore(failure), record, signFn),
        (error: unknown) => {
          assert.ok(error instanceof GlauxError);
          assert.equal(error.code, "GLAUX");
          assert.equal(error.cause, failure);
          return true;
        },
      );
    }
    assert.equal(signCalls, 0, "signFn must never run when the store throws");
  });
});

// ---------------------------------------------------------------------------------------------------------------
// 5. codec/cursor.ts
// ---------------------------------------------------------------------------------------------------------------

describe("byte cursors over Node Buffer inputs", () => {
  it("ByteReader.bytes returns a copy, not a view of the Buffer it reads", () => {
    const source = Buffer.from([1, 2, 3, 4, 5, 6]);
    const reader = new ByteReader(source);
    const head = reader.bytes(2);
    const tail = reader.varBytes(1);
    reader.assertEof();

    assert.equal(Buffer.isBuffer(head), false);
    assert.equal(Buffer.isBuffer(tail), false);
    assert.notEqual(head.buffer, source.buffer);
    assert.notEqual(tail.buffer, source.buffer);

    source.fill(0xff);
    assert.deepEqual([...head], [1, 2]);
    assert.deepEqual([...tail], [4, 5, 6]);

    // And the other way: writing to what was read leaves the source alone.
    const again = Buffer.from([9, 8, 7]);
    const copy = new ByteReader(again).bytes(3);
    copy.fill(0);
    assert.deepEqual([...again], [9, 8, 7]);
  });

  it("ByteWriter.bytes copies the Buffer it is given", () => {
    const input = Buffer.from([0xaa, 0xbb, 0xcc]);
    const writer = new ByteWriter().bytes(input).varBytes(input, 1);
    input.fill(0);
    assert.equal(writer.toHex(), "0xaabbcc03aabbcc");
  });
});

describe("upgrade reservations and SLH authorizations", () => {
  const record = {
    kind: "upgrade", account: IMPL_ADDR, n: 6n, currentEpoch: 5n, target: ENTRY_ADDR,
    codeHash: bytesToHex(seedBytes(1)), validUntil: 20n, pqRoot: bytesToHex(seedBytes(2)),
  } as const;

  it("allocates contiguous epochs from the higher of observed and reserved state per account", async () => {
    const store = new InMemoryJournalStore();
    let unexpectedSignatures = 0;
    const sign = () => ++unexpectedSignatures;
    await assert.rejects(guardBeforeSign(store, { ...record, n: 7n }, sign), EquivocationError);
    assert.equal(store.size, 0);
    assert.equal(store.highestUpgradeEpoch(IMPL_ADDR), undefined);

    await assert.rejects(guardBeforeSign(store, record, () => { throw new Error("signer offline"); }), /signer offline/);
    const digest = upgradeDigest(IMPL_ADDR, ENTRY_ADDR, record.codeHash, 6n, 20n, record.pqRoot);
    assert.equal(store.get(journalPositionKey(record).key), digest);
    assert.equal(store.highestUpgradeEpoch(IMPL_ADDR), 6n);
    await assert.rejects(guardBeforeSign(store, { ...record, n: 4n, currentEpoch: 0n }, sign), EquivocationError);
    await assert.rejects(guardBeforeSign(store, { ...record, n: 8n }, sign), EquivocationError);
    assert.equal(store.size, 1);
    assert.equal(store.reserveOrVerify({ ...record, n: 7n }).status, "reserved");
    assert.equal(store.reserveOrVerify({ ...record, n: 11n, currentEpoch: 10n }).status, "reserved");
    assert.equal(store.reserveOrVerify(record).status, "existing");
    await assert.rejects(guardBeforeSign(store, { ...record, validUntil: 21n }, sign), EquivocationError);
    assert.equal(store.highestUpgradeEpoch(IMPL_ADDR), 11n);
    assert.equal(store.reserveOrVerify({ ...record, account: RECIPIENT_ADDR, currentEpoch: 0n, n: 1n }).status, "reserved");
    assert.equal(store.highestUpgradeEpoch(RECIPIENT_ADDR), 1n);
    assert.equal(unexpectedSignatures, 0);
  });

  it("renews only the highest unchanged upgrade with a strictly later expiry", async () => {
    const store = new InMemoryJournalStore();
    await guardBeforeSign(store, record, () => "signed");
    const renewal = { ...record, validUntil: 21n, target: hexToBytes(record.target) };
    const position = journalPositionKey(renewal);
    await guardBeforeSign(store, renewal, () => assert.equal(store.get(position.key), position.payloadHash));
    assert.equal(store.reserveOrVerify(renewal).status, "existing");
    assert.equal(store.size, 1);
    let unexpectedSignatures = 0;
    for (const change of [
      { validUntil: 20n }, { target: RECIPIENT_ADDR }, { codeHash: bytesToHex(seedBytes(3)) },
      { pqRoot: bytesToHex(seedBytes(4)) },
    ]) {
      await assert.rejects(guardBeforeSign(store, { ...record, validUntil: 22n, ...change },
        () => ++unexpectedSignatures), EquivocationError);
    }
    assert.equal(store.get(position.key), position.payloadHash);
    assert.equal(store.highestUpgradeEpoch(IMPL_ADDR), 6n);
    assert.equal(unexpectedSignatures, 0);
  });

  it("validates the transition reported by an external store before signing", async () => {
    const previousUpgrade = { n: 6n, validUntil: 20n, payloadHash: journalPositionKey(record).payloadHash };
    let unexpectedSignatures = 0;
    for (const [request, receipt, error] of [
      [{ ...record, n: 8n }, { highestUpgradeEpoch: 8n, previousUpgrade }, EquivocationError],
      [{ ...record, n: 4n, currentEpoch: 0n }, { highestUpgradeEpoch: 6n, previousUpgrade }, EquivocationError],
      [record, { highestUpgradeEpoch: 5n, previousUpgrade: null }, GlauxError],
      [{ ...record, n: 8n }, { highestUpgradeEpoch: 8n }, CodecError],
      [{ ...record, validUntil: 19n }, { highestUpgradeEpoch: 6n, previousUpgrade }, EquivocationError],
      [{ ...record, validUntil: 21n, target: RECIPIENT_ADDR }, { highestUpgradeEpoch: 6n, previousUpgrade }, EquivocationError],
    ] as const) {
      const store: JournalStore = {
        reserveOrVerify: () => ({ ...journalPositionKey(request), status: "reserved", ...receipt }),
      };
      await assert.rejects(guardBeforeSign(store, request, () => ++unexpectedSignatures), error);
    }
    assert.equal(unexpectedSignatures, 0);
  });

  it("uses the same store status for receipt validation and the upgrade transition", async () => {
    const request = { ...record, n: 8n };
    let statusReads = 0;
    let signCalls = 0;
    const store: JournalStore = {
      reserveOrVerify: () => ({
        ...journalPositionKey(request), highestUpgradeEpoch: 8n, previousUpgrade: null,
        get status() { return ++statusReads === 1 ? "reserved" as const : "existing" as const; },
      }),
    };
    await assert.rejects(guardBeforeSign(store, request, () => ++signCalls), GlauxError);
    assert.equal(signCalls, 0);
  });

  it("keeps the original upgrade window mandatory and bounded", async () => {
    const store = new InMemoryJournalStore();
    const { currentEpoch: _, ...unbounded } = record;
    let unexpectedSignatures = 0;
    for (const request of [unbounded, { ...record, n: 5n }, { ...record, n: 65542n }]) {
      await assert.rejects(guardBeforeSign(store, request as typeof record, () => ++unexpectedSignatures), CodecError);
    }
    assert.equal(store.size, 0);
    assert.equal(unexpectedSignatures, 0);
    assert.equal(checkUpgradeEpoch(65541, 5), 65541n);
    assert.equal(checkUpgradeEpoch(0xffffffff, 0xffff0000), 0xffffffffn);
    assert.throws(() => checkUpgradeEpoch(0x100000000, 0xffffffff), CodecError);
  });

  it("rejects empty identities and zero sequence numbers before reserving or signing", async () => {
    const invalid: JournalEntryRecord[] = [
      { ...record, target: ZERO_ADDRESS }, { ...record, codeHash: ZERO_WORD }, { ...record, codeHash: EMPTY_CODE_HASH },
      { ...record, pqRoot: ZERO_WORD }, { ...record, validUntil: 0n },
      { kind: "update", account: IMPL_ADDR, updateNonce: 0, payloadHash: record.codeHash },
      { kind: "pqCert", account: IMPL_ADDR, oldPqRoot: ZERO_WORD, payloadHash: record.codeHash },
      { kind: "migra", account: IMPL_ADDR, pqRoot: ZERO_WORD, payloadHash: record.codeHash },
      { kind: "pqSetModule", account: IMPL_ADDR, pqRoot: ZERO_WORD, moduleEpoch: 1, payloadHash: record.codeHash },
      { kind: "pqSetModule", account: IMPL_ADDR, pqRoot: record.pqRoot, moduleEpoch: 0, payloadHash: record.codeHash },
    ];
    const store = new InMemoryJournalStore();
    let unexpectedSignatures = 0;
    let reservations = 0;
    for (const request of invalid) {
      assert.throws(() => store.reserveOrVerify(request), CodecError);
      await assert.rejects(guardBeforeSign({
        reserveOrVerify(rec) { reservations++; return store.reserveOrVerify(rec); },
      }, request, () => ++unexpectedSignatures), CodecError);
    }
    assert.equal(store.size, 0);
    assert.equal(reservations, 0);
    assert.equal(unexpectedSignatures, 0);
  });

  it("refuses a curve update before reserving a position or invoking an SLH signer", async () => {
    const store = new InMemoryJournalStore();
    const journal = new SlhAuthorizationJournal(store);
    let calls = 0;
    await assert.rejects(async () => journal.sign({
      kind: "update", account: IMPL_ADDR, updateNonce: 1n, payloadHash: record.codeHash,
    }, {
      pk: record.pqRoot, keyId: record.codeHash, async signDigest() { calls++; return "0x"; },
    }), GlauxError);
    assert.equal(store.size, 0);
    assert.equal(calls, 0);
  });
});

it("pins the clone family before accepting deployed signature magic for ERC-1271 or ERC-6492", async () => {
  const unknownCode = bytesToHex(cloneRuntime(RECIPIENT_ADDR));
  const reads: string[] = [];
  const provider: Eip1193Provider = { async request({ method, params }) {
    reads.push(method);
    if (method === "eth_getBlockByNumber") return { number: "0x12" };
    assert.equal(params?.at(-1), "0x12");
    if (method === "eth_getCode") return unknownCode;
    throw new Error("unexpected account call");
  } };
  const expected = { impl: IMPL_ADDR };
  assert.equal((await verifyErc1271Onchain(provider, ENTRY_ADDR, ZERO_WORD, "0x", expected)).reason, "WRONG_CLONE");
  assert.equal((await verifyErc6492Offchain(provider, ENTRY_ADDR, ZERO_WORD, "0x", expected)).valid, false);
  assert.ok(!reads.includes("eth_call"));
});
