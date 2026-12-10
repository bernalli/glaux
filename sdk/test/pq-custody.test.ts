// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { before, describe, it } from "node:test";
import {
  type Hex, type PqSeedEnvelope, CodecError, EquivocationError, InMemoryJournalStore, InMemorySlhCounterStore,
  PQ_HEALTHCHECK_CONTEXT, SignerError, SlhAuthorizationJournal, ZERO_WORD, bytesToHex, createPqHealthcheckChallenge,
  hexToBytes, keyId, openCustodiedSlhSigner, rekeyPqSeedEnvelope, sealPqSeed, signPqHealthcheck, unsealPqSeed,
  utf8ToBytes, validatePqReserveCustody, validatePqSeedEnvelope, verifyPqHealthcheck, verifySlhDsaSha2_128s,
} from "../src/index.js";

const seed = crypto.getRandomValues(new Uint8Array(48));
const kek = crypto.getRandomValues(new Uint8Array(32));
const account = bytesToHex(new Uint8Array(20).fill(1));
const binding = { account, slotIndex: 1, factorKind: "device-enclave" } as const;
const password = "test password for custody";
const word = (n: number) => bytesToHex(new Uint8Array(32).fill(n));

function flip(hex: Hex, index: number): Hex {
  const b = hexToBytes(hex);
  b[index] = b[index]! ^ 1;
  return bytesToHex(b);
}

describe("encrypted PQ custody", () => {
  let envelope: PqSeedEnvelope;
  before(async () => { envelope = await sealPqSeed(seed, binding, kek); });

  it("round-trips serialized envelopes and rotates raw and password wrapping in both directions", async () => {
    const saved = validatePqSeedEnvelope(JSON.parse(JSON.stringify(envelope)));
    assert.deepEqual(await unsealPqSeed(saved, kek), seed);
    const rotated = await rekeyPqSeedEnvelope(saved, kek, "passphrase", password);
    assert.equal(rotated.fingerprint, saved.fingerprint);
    assert.equal(rotated.wrapping.mode, "pbkdf2-sha256");
    assert.equal(rotated.wrapping.iterations, 600_000);
    assert.equal(hexToBytes(rotated.wrapping.salt).length, 16);
    assert.equal(hexToBytes(rotated.iv).length, 12);
    assert.deepEqual(await unsealPqSeed(rotated, password), seed);
    const next = await rekeyPqSeedEnvelope(rotated, password, "cloud-e2e", kek);
    assert.equal(next.wrapping.mode, "raw");
    assert.notEqual(next.iv, saved.iv);
    assert.deepEqual(await unsealPqSeed(next, kek), seed);
  });

  it("rejects altered metadata, ciphertext, tag and unsupported formats", async () => {
    for (const change of [
      { account: bytesToHex(new Uint8Array(20)) }, { slotIndex: 0 }, { factorKind: "recovery-factor" },
      { fingerprint: flip(envelope.fingerprint, 0) }, { pk: word(2), fingerprint: keyId(word(2)) },
      { ciphertext: flip(envelope.ciphertext, 0) }, { ciphertext: flip(envelope.ciphertext, 63) },
      { iv: flip(envelope.iv, 0) }, { version: 2 }, { extra: true },
    ]) {
      await assert.rejects(unsealPqSeed({ ...envelope, ...change }, kek), /custody|envelope/);
    }
    await assert.rejects(sealPqSeed(seed, { ...binding, factorKind: "passphrase" }, kek), SignerError);
  });

  it("checks the derived key after successful authentication", async () => {
    const aes = await crypto.subtle.importKey("raw", kek, "AES-GCM", false, ["encrypt"]);
    const e = envelope;
    const aad = JSON.stringify(["glaux.pq-custody", e.version, e.account, e.slotIndex, e.fingerprint, e.factorKind]);
    const encrypted = await crypto.subtle.encrypt({
      name: "AES-GCM", iv: Uint8Array.from(hexToBytes(e.iv)), additionalData: new TextEncoder().encode(aad),
    }, aes, new Uint8Array(48));
    await assert.rejects(unsealPqSeed({ ...e, ciphertext: bytesToHex(new Uint8Array(encrypted)) }, kek), SignerError);
  });

  it("rejects wrong credentials without exposing seed, key or password", async () => {
    const wrong = new Uint8Array(32).fill(31);
    const wrapped = await sealPqSeed(seed, { ...binding, factorKind: "cloud-e2e" }, password);
    assert.throws(() => validatePqSeedEnvelope({
      ...wrapped, wrapping: { ...wrapped.wrapping, iterations: 1 },
    }), CodecError);
    for (const attempt of [() => unsealPqSeed(envelope, wrong), () => unsealPqSeed(wrapped, password + "!")]) {
      await assert.rejects(attempt, error => {
        assert.ok(error instanceof SignerError);
        for (const secret of [seed, kek, wrong]) {
          assert.ok(!error.message.includes(bytesToHex(secret).slice(2)));
          assert.ok(!error.message.includes(secret.toString()));
        }
        assert.ok(!error.message.includes(password));
        assert.equal(error.cause, undefined);
        return true;
      });
    }
  });

  it("separates health checks from operational signatures and journal positions", async () => {
    const counts = new InMemorySlhCounterStore();
    const store = new InMemoryJournalStore();
    const journal = new SlhAuthorizationJournal(store);
    const signer = await openCustodiedSlhSigner(envelope, kek, counts);
    const challenge = createPqHealthcheckChallenge();
    assert.equal(challenge.length, 32);
    assert.notDeepEqual(challenge, createPqHealthcheckChallenge());
    const health = await signPqHealthcheck(signer, challenge);
    assert.equal(store.size, 0);
    assert.equal(counts.current(signer.keyId), 1n);
    assert.equal(PQ_HEALTHCHECK_CONTEXT, "glaux.healthcheck.v1");
    assert.ok(verifySlhDsaSha2_128s(signer.pk, challenge, health, utf8ToBytes(PQ_HEALTHCHECK_CONTEXT)));
    assert.ok(verifyPqHealthcheck(signer.pk, challenge, health));
    assert.equal(verifyPqHealthcheck(signer.pk, createPqHealthcheckChallenge(), health), false);
    assert.equal(verifySlhDsaSha2_128s(signer.pk, challenge, health, new Uint8Array()), false);

    const record = { kind: "update", account, updateNonce: 0, payloadHash: challenge } as const;
    const operational = await journal.sign(record, signer);
    assert.ok(verifySlhDsaSha2_128s(signer.pk, challenge, operational));
    assert.equal(verifyPqHealthcheck(signer.pk, challenge, operational), false);
    await assert.rejects(journal.sign({ ...record, payloadHash: word(3) }, signer), EquivocationError);
    assert.equal(store.size, 1);
    assert.equal(counts.current(signer.keyId), 2n);
  });
});

describe("reserve custody diversity", () => {
  const slots = [0, 1, 2, 3].map(slotIndex => ({
    slotIndex, fingerprint: word(slotIndex + 1), factorKind: "device-enclave" as const,
    provider: `provider-${slotIndex}`, everyday: slotIndex < 2,
  }));

  it("accepts independent everyday providers for each supported reserve size", () => {
    for (const size of [2, 3, 4]) validatePqReserveCustody(slots.slice(0, size), 2);
  });

  it("rejects shared providers even when their factor kinds differ", () => {
    const first = slots[0]!;
    const second = slots[1]!;
    for (const factorKind of ["device-enclave", "cloud-e2e"] as const) {
      assert.throws(() => validatePqReserveCustody([
        first, { ...second, factorKind, provider: first.provider }, slots[2]!,
      ], 2), SignerError);
    }
  });

  it("requires a two-slot quorum with distinct positions and nonzero fingerprints", () => {
    const first = slots[0]!;
    const second = slots[1]!;
    for (const patch of [
      { slotIndex: first.slotIndex }, { slotIndex: 4 }, { fingerprint: first.fingerprint },
      { fingerprint: "0x12" as Hex }, { fingerprint: ZERO_WORD }, { everyday: false }, { provider: "" },
    ]) assert.throws(() => validatePqReserveCustody([first, { ...second, ...patch }], 2));
    assert.throws(() => validatePqReserveCustody([first], 2));
    assert.throws(() => validatePqReserveCustody([...slots, first], 2));
    assert.throws(() => validatePqReserveCustody(slots, 3));
  });
});
