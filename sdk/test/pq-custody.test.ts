// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { before, describe, it } from "node:test";
import {
  type Hex, type PqSeedEnvelope, CodecError, EquivocationError, InMemoryJournalStore, InMemorySlhCounterStore,
  PQ_HEALTHCHECK_CONTEXT, SignerError, SlhAuthorizationJournal, ZERO_WORD, bytesToHex, createPqHealthcheckChallenge,
  hexToBytes, keyId, openCustodiedSlhSigner, pqcertDigest, rekeyPqSeedEnvelope, sealPqSeed, signPqHealthcheck, unsealPqSeed,
  utf8ToBytes, validatePqReserveCustody, validatePqSeedEnvelope, verifyPqHealthcheck, verifyPqSig,
  verifySlhDsaSha2_128s,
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

  it("rejects a ciphertext transplanted from another slot under the same key", async () => {
    const other = await sealPqSeed(seed, { ...binding, slotIndex: 2 }, kek);
    assert.deepEqual(await unsealPqSeed(other, kek), seed);
    for (const target of [envelope, await sealPqSeed(seed, { ...binding, factorKind: "cloud-e2e" }, kek)]) {
      await assert.rejects(unsealPqSeed({ ...target, iv: other.iv, ciphertext: other.ciphertext }, kek), SignerError);
    }
  });

  it("rejects malformed wrapping parameters and non-canonical encodings", () => {
    // Same value in uppercase when it has a letter, otherwise a forced uppercase digit pair.
    const upper = (hex: Hex) => {
      const text = `0x${hex.slice(2).toUpperCase()}`;
      return text !== hex ? text : `0xAB${hex.slice(4)}`;
    };
    const pbkdf2 = { mode: "pbkdf2-sha256", iterations: 600_000, salt: bytesToHex(new Uint8Array(16)) };
    for (const change of [
      { factorKind: "passphrase" },
      { wrapping: { mode: "raw", salt: pbkdf2.salt } },
      { wrapping: { mode: "aes-kw" } },
      { wrapping: { ...pbkdf2, salt: bytesToHex(new Uint8Array(15)) } },
      { wrapping: { ...pbkdf2, iterations: "600000" } },
      { wrapping: { ...pbkdf2, extra: 1 } },
      { account: upper(envelope.account) }, { pk: upper(envelope.pk) }, { iv: upper(envelope.iv) },
      { iv: bytesToHex(new Uint8Array(16)) }, { ciphertext: envelope.ciphertext.slice(0, -2) },
      { ciphertext: `${envelope.ciphertext}00` }, { slotIndex: 4 }, { slotIndex: 1.5 }, { slotIndex: "1" },
      { version: "1" }, { factorKind: "hardware" }, { fingerprint: ZERO_WORD },
    ]) {
      assert.throws(() => validatePqSeedEnvelope({ ...envelope, ...change }), CodecError, JSON.stringify(change));
    }
    for (const value of [null, [], "envelope", hexToBytes(envelope.iv)]) {
      assert.throws(() => validatePqSeedEnvelope(value), CodecError);
    }
  });

  it("rekeys only to a usable replacement and preserves the binding", async () => {
    const wrong = new Uint8Array(32).fill(7);
    await assert.rejects(rekeyPqSeedEnvelope(envelope, wrong, "passphrase", kek), /passphrase required/);
    await assert.rejects(rekeyPqSeedEnvelope(envelope, wrong, "cloud-e2e", ""), /nonempty passphrase/);
    await assert.rejects(rekeyPqSeedEnvelope(envelope, kek, "cloud-e2e", new Uint8Array(31)), CodecError);
    await assert.rejects(rekeyPqSeedEnvelope(envelope, wrong, "cloud-e2e", kek), /could not open custody seed/);
    await assert.rejects(rekeyPqSeedEnvelope(envelope, kek, "hardware" as "cloud-e2e", kek), CodecError);
    const fresh = crypto.getRandomValues(new Uint8Array(32));
    const next = await rekeyPqSeedEnvelope(envelope, kek, "recovery-factor", fresh);
    assert.deepEqual(
      [next.account, next.slotIndex, next.pk, next.fingerprint, next.factorKind],
      [envelope.account, envelope.slotIndex, envelope.pk, envelope.fingerprint, "recovery-factor"],
    );
    assert.notEqual(next.iv, envelope.iv);
    assert.ok(fresh.some(byte => byte !== 0), "the caller's replacement key is not cleared");
    assert.deepEqual(await unsealPqSeed(next, fresh), seed);
    await assert.rejects(unsealPqSeed(next, kek), SignerError);
  });

  it("rejects unpaired surrogates for new wrapping and can rotate legacy passphrases", async () => {
    const passphraseBinding = { ...binding, factorKind: "passphrase" } as const;
    for (const invalid of ["a\ud800", "\udfffz"]) {
      await assert.rejects(sealPqSeed(seed, passphraseBinding, invalid), /surrogate/);
      await assert.rejects(rekeyPqSeedEnvelope(envelope, new Uint8Array(32), "passphrase", invalid), /surrogate/);
    }
    // Version 1 encoded unpaired surrogates as U+FFFD. This produces the same PBKDF2 input.
    const legacy = await sealPqSeed(seed, passphraseBinding, "a\ufffd");
    assert.deepEqual(await unsealPqSeed(legacy, "a\ud800"), seed);
    const rotated = await rekeyPqSeedEnvelope(legacy, "a\ud800", "passphrase", "\ud83d\udd10");
    assert.deepEqual(await unsealPqSeed(rotated, "\ud83d\udd10"), seed);
  });

  it("reports replacement sealing failures after authenticating the old key", async (t) => {
    t.mock.method(crypto.subtle, "encrypt", async () => { throw new Error("encryption unavailable"); });
    await assert.rejects(rekeyPqSeedEnvelope(envelope, kek, "cloud-e2e", kek), /could not seal custody seed/);
  });

  it("refuses to open a signer without a persistent counter store or with the wrong key", async () => {
    for (const store of [undefined, null, {}, { incrementAndPersist: 1 }]) {
      await assert.rejects(openCustodiedSlhSigner(envelope, kek, store as never), SignerError);
    }
    await assert.rejects(
      openCustodiedSlhSigner(envelope, new Uint8Array(32), new InMemorySlhCounterStore()), /could not open custody seed/,
    );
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
    assert.equal(verifyPqSig(challenge, signer.keyId, { index: 1, pk: signer.pk, sig: health }), false);

    const oldPqRoot = word(2);
    const digest = pqcertDigest(account, oldPqRoot, word(3));
    const record = { kind: "pqCert", account, oldPqRoot, payloadHash: digest } as const;
    const operational = await journal.sign(record, signer);
    assert.ok(verifySlhDsaSha2_128s(signer.pk, digest, operational));
    assert.ok(verifyPqSig(digest, signer.keyId, { index: 1, pk: signer.pk, sig: operational }));
    assert.equal(verifyPqHealthcheck(signer.pk, digest, operational), false);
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

  it("rejects malformed policy input", () => {
    const first = slots[0]!;
    const second = slots[1]!;
    for (const patch of [
      { provider: "Provider-1" }, { provider: first.provider.toUpperCase() }, { provider: "-lead" },
      { provider: 7 }, { everyday: "yes" }, { factorKind: "hardware" }, { slotIndex: -1 }, { slotIndex: 1.5 },
      { extra: true },
    ]) {
      assert.throws(() => validatePqReserveCustody([first, { ...second, ...patch } as never], 2), JSON.stringify(patch));
    }
    for (const threshold of [1, 2n, "2", 4]) {
      assert.throws(() => validatePqReserveCustody([first, second], threshold as never));
    }
    assert.throws(() => validatePqReserveCustody({ length: 2, 0: first, 1: second } as never, 2));
    assert.throws(() => validatePqReserveCustody([first, null as never], 2));
  });
});
