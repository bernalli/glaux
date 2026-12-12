// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  type CompactPolicy,
  type Hex,
  type ModuleInit,
  COMPACT_V2_SELECTORS,
  CodecError,
  bytesToHex,
  compute7579BootstrapPolicyHash,
  compute7579Namespace,
  computeCompactPolicyHash,
  encodeCompactEnrollment,
} from "../src/index.js";

function repeatByte(byte: string, length: number): Hex {
  return `0x${byte.repeat(length)}`;
}

const salt = repeatByte("11", 32);
const validator: ModuleInit = {
  typeId: 1, module: repeatByte("ab", 20), codeHash: repeatByte("22", 32), initData: "0x",
};
const hook: ModuleInit = {
  typeId: 4, module: repeatByte("cd", 20), codeHash: repeatByte("33", 32), initData: repeatByte("42", 33),
};
const policy: CompactPolicy = {
  verifier: repeatByte("ab", 20), verifierCodeHash: salt, suiteId: 2, keysHash: repeatByte("22", 32),
  verifierGas: 0xffffffff, validAfter: 0x0102030405, validUntil: 0xffffffffff, domainTag: repeatByte("33", 32),
};

// Expected values were computed using an independent Solidity ABI encoder and Ethereum Keccak-256.
test("bootstrap hash covers the array offset, tuple order, dynamic data and its padding", () => {
  assert.equal(compute7579BootstrapPolicyHash(salt, []),
    "0x943234307b82a2b3b5478dece119f8b8bb5c0d3ffc3c8e45086f16b423e6a0c9");
  assert.equal(compute7579BootstrapPolicyHash(salt, [validator]),
    "0x3f7091a15b8ea2123c9062684cf2da5c614f9499ab7fa9e78e3f0aadced59c64");
  assert.equal(compute7579BootstrapPolicyHash(salt, [validator, hook]),
    "0x9c7dc8797921953cc2c5495d99f099f2e0516913deafe9048b518c1e11b56dd2");
  assert.equal(compute7579BootstrapPolicyHash(salt, [hook, validator]),
    "0xa7692aa1762326bfd3d92277f3feeda2b7912ef0c8c15bfde220dc9d10a3186a");
});

test("namespace binds mode, module epoch, and policy commitment", () => {
  const classic = compute7579Namespace(false, 0xffffffff, salt);
  assert.equal(classic, "0xae6c27ec232f8dbf40a2fca3579ae4981749cb13f789864bffd5be0405c1f0aa");
  assert.equal(compute7579Namespace(true, 0xffffffff, salt),
    "0x6af5d905bad95c77a20c52d2ceeef62abdcc0f41c6762458ab798ec8413d2d54");
  assert.notEqual(compute7579Namespace(false, 0, salt), classic);
  assert.notEqual(compute7579Namespace(false, 0xffffffff, repeatByte("00", 32)), classic);
});

test("compact singleton policy hash binds the verifier, suite, key blob, gas, validity and domain", () => {
  assert.equal(computeCompactPolicyHash(policy),
    "0x8b1bd4bdff0720f9e8c1af508410d467bf87c6f32f8c6cf70a9a4afa14f63019");
});

test("compact enrollment matches the canonical ABI tuple and padded bytes tail", () => {
  const keysHash = "0x22ae6da6b482f9b1b19b0b897c3fd43884180a1c5ee361e1107a1bc635649dda";
  const enrollmentPolicy = { ...policy, keysHash } as const;
  // cast abi-encode for (Policy, bytes) with blob 0x0102.
  const expected = [
    "000000000000000000000000abababababababababababababababababababab",
    "0000000000000000000000000000000000000000000000000000000000000002",
    "00000000000000000000000000000000000000000000000000000000ffffffff",
    "0000000000000000000000000000000000000000000000000000000102030405",
    "000000000000000000000000000000000000000000000000000000ffffffffff",
    "1111111111111111111111111111111111111111111111111111111111111111",
    "22ae6da6b482f9b1b19b0b897c3fd43884180a1c5ee361e1107a1bc635649dda",
    "3333333333333333333333333333333333333333333333333333333333333333",
    "0000000000000000000000000000000000000000000000000000000000000120",
    "0000000000000000000000000000000000000000000000000000000000000002",
    "0102000000000000000000000000000000000000000000000000000000000000",
  ];
  assert.equal(bytesToHex(encodeCompactEnrollment(enrollmentPolicy, "0x0102")), "0x" + expected.join(""));
  assert.throws(() => encodeCompactEnrollment(enrollmentPolicy, "0x0103"), CodecError);
  assert.throws(() => encodeCompactEnrollment({ ...enrollmentPolicy, validUntil: 1n << 40n }, "0x0102"), CodecError);
});

test("compact selectors match the singleton entry points", () => {
  assert.deepEqual(COMPACT_V2_SELECTORS, {
    SEL_ENROLL_POLICY: "0x3e4d6499", SEL_ENROLL_AND_SPEND: "0xf04b7382",
    SEL_COMPACT_SPEND: "0x6b43db6f", SEL_COMPACT_EXEC4337: "0xb53d6683",
  });
});

test("policy hashes reject malformed ABI values before encoding", () => {
  assert.throws(() => compute7579BootstrapPolicyHash("0x", []), CodecError);
  assert.throws(() => compute7579BootstrapPolicyHash(salt, [{ ...validator, typeId: 1n << 256n }]), CodecError);
  assert.throws(() => compute7579BootstrapPolicyHash(salt, [{ ...validator, module: "0x12" }]), CodecError);
  assert.throws(() => compute7579BootstrapPolicyHash(salt, [{ ...validator, codeHash: "0x12" }]), CodecError);
  assert.throws(() => compute7579Namespace(1 as unknown as boolean, 0, salt), CodecError);
  assert.throws(() => compute7579Namespace(false, 1n << 32n, salt), CodecError);
  assert.throws(() => compute7579Namespace(false, 0, "0x"), CodecError);
  assert.throws(() => computeCompactPolicyHash({ ...policy, suiteId: 256 }), CodecError);
  assert.throws(() => computeCompactPolicyHash({ ...policy, verifierGas: 1n << 32n }), CodecError);
  assert.throws(() => computeCompactPolicyHash({ ...policy, validAfter: -1 }), CodecError);
  assert.throws(() => computeCompactPolicyHash({ ...policy, validUntil: 1n << 40n }), CodecError);
});
