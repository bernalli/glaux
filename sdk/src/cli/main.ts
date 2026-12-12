#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/// <reference types="node" />

import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { performance } from "node:perf_hooks";
import { slotMaterialLength } from "../commitment.js";
import { AddressVerificationError, hexValue, verifyAddressClaim, type BirthProofMode } from "../verifyAddress.js";

const help = `Usage: glaux-sdk verify-address --claim FILE|- [options]
Read an address claim, recovery descriptor, hex segment, or binary segment.

  --manifest FILE [--allow-non-canonical]
  --account-impl ADDR   --deployer ADDR   --init-hash HEX32
  --address ADDR        (compare the computed address to an independent expectation)
  --expect-curve-key KIND:HEX  --expect-pq-pk HEX32   (repeatable)
  --expect-module ADDR:HEX32   --expect-init-policy HEX32
  --proofs all|pq|none  (default: all)   --json

Full verification requires an independently obtained canonical manifest, implementation, or init hash.
Supply independent --expect-curve-key or --expect-pq-pk values for every revealed key.
For a committed module, also supply --expect-module ADDR:HEX32 and --expect-init-policy HEX32.
The certificate covers birth only. Both partial modes report PARTIAL_VERIFIED.`;

const started = performance.now();
const elapsed = () => Math.round((performance.now() - started) * 1000) / 1000;
/** Match the sorted, single-line JSON certificate emitted by the standalone verifier. */
function jsonLine(value: unknown): string {
  if (Array.isArray(value)) return "[" + value.map(jsonLine).join(", ") + "]";
  if (value !== null && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    return "{" + Object.keys(obj).sort().map(k => JSON.stringify(k) + ": " + jsonLine(obj[k])).join(", ") + "}";
  }
  return JSON.stringify(value);
}
const args = process.argv.slice(2);
const json = args.includes("--json");
function usage(message: string): never { throw new AddressVerificationError("USAGE", 2, message); }
function parse() {
  if (args.shift() !== "verify-address") usage("expected the verify-address subcommand");
  const parsed = parseArgs({ args, allowPositionals: true, tokens: true, options: {
    "birth-segment": { type: "string" }, claim: { type: "string" }, manifest: { type: "string" }, "allow-non-canonical": { type: "boolean" },
    "account-impl": { type: "string" }, deployer: { type: "string" }, "init-hash": { type: "string" },
    address: { type: "string" }, "expected-account": { type: "string" }, "expect-module": { type: "string" },
    "expected-module": { type: "string" }, "expect-init-policy": { type: "string" }, "expected-policy-hash": { type: "string" },
    "expect-curve-key": { type: "string", multiple: true }, "expect-pq-pk": { type: "string", multiple: true },
    proofs: { type: "string" }, json: { type: "boolean" }, help: { type: "boolean", short: "h" },
  } });
  const seen = new Set<string>();
  for (const token of parsed.tokens) {
    if (token.kind !== "option" || token.name === "expect-curve-key" || token.name === "expect-pq-pk") continue;
    if (seen.has(token.name)) usage(`duplicate option --${token.name}`);
    seen.add(token.name);
  }
  const files = [parsed.values.claim, parsed.values["birth-segment"], ...parsed.positionals].filter(p => p !== undefined);
  if (!parsed.values.help && files.length !== 1) usage("supply exactly one claim or birth segment");
  return { ...parsed.values, claim: files[0] };
}
function alias(first?: string, second?: string) {
  if (first !== undefined && second !== undefined && first !== second) usage("conflicting option aliases");
  return first ?? second;
}
function main() {
  if (args.length === 1 && (args[0] === "--help" || args[0] === "-h")) { console.log(help); return; }
  let opts: ReturnType<typeof parse>;
  try { opts = parse(); } catch (error) { usage(error instanceof Error ? error.message : "invalid options"); }
  if (opts.help) { console.log(help); return; }
  if (!opts.claim) usage("--claim FILE|- is required");
  if (opts.claim === "-" && opts.manifest === "-") usage("claim and manifest cannot both read stdin");
  if (opts.proofs !== undefined && !["all", "pq", "none"].includes(opts.proofs)) usage("invalid proof mode");
  const raw = readFileSync(opts.claim === "-" ? 0 : opts.claim);
  const text = raw.toString("utf8").trim();
  const input = text.startsWith("{") ? new TextDecoder("utf-8", { fatal: true }).decode(raw) :
    /^(?:0x)?[0-9a-fA-F]+$/.test(text) ? text : raw;
  const address = alias(opts.address, opts["expected-account"]);
  const moduleSpec = alias(opts["expect-module"], opts["expected-module"]);
  const policy = alias(opts["expect-init-policy"], opts["expected-policy-hash"]);
  const module = moduleSpec?.split(":");
  if (module && module.length > 2) usage("expected ADDR:HEX32 for module");
  const curveKeys = (opts["expect-curve-key"] ?? []).map(pair => {
    const [kindText, key, extra] = pair.split(":");
    if (extra !== undefined || !kindText || !/^[1-4]$/.test(kindText)) usage("expected KIND:HEX for curve key");
    const kind = Number(kindText);
    return { kind, key: hexValue(key, "key", slotMaterialLength(kind)) };
  });
  const certificate = verifyAddressClaim(input, {
    ...(opts.manifest === undefined ? {} : { manifest: readFileSync(opts.manifest === "-" ? 0 : opts.manifest, "utf8") }),
    ...(opts.proofs === undefined ? {} : { proofs: opts.proofs as BirthProofMode }),
    allowNonCanonical: opts["allow-non-canonical"] === true,
    ...(opts["account-impl"] === undefined ? {} : { accountImpl: hexValue(opts["account-impl"], "accountImpl", 20) }),
    ...(opts["init-hash"] === undefined ? {} : { initHash: hexValue(opts["init-hash"], "initHash", 32) }),
    ...(opts.deployer === undefined ? {} : { deployer: hexValue(opts.deployer, "deployer", 20) }),
    ...(address === undefined ? {} : { address: hexValue(address, "address", 20) }),
    expect: {
      curveKeys, pqPublicKeys: (opts["expect-pq-pk"] ?? []).map(pk => hexValue(pk, "pk", 32)),
      ...(module === undefined ? {} : { initialModule: hexValue(module[0], "module", 20) }),
      ...(module?.[1] === undefined ? {} : { initialModuleCodeHash: hexValue(module[1], "moduleCodeHash", 32) }),
      ...(policy === undefined ? {} : { initPolicyHash: hexValue(policy, "initPolicyHash", 32) }),
    },
  });
  if (json) { console.log(jsonLine({ ...certificate, elapsed_ms: elapsed() })); return; }
  for (const [i, k] of certificate.curveKeys.entries()) console.log(`curve[${i}] kind ${k.kind} key ${k.key} slot ${certificate.slotHashes[i]}`);
  for (const [i, pk] of certificate.pqPublicKeys.entries()) console.log(`reserve[${i}] ${pk ?? "empty"} keyId ${certificate.keyIds[i]}`);
  for (const f of ["pqRoot", "X", "commitment", "initialModule", "initialModuleCodeHash", "initPolicyHash"] as const) {
    console.log(`${f} ${certificate[f]}`);
  }
  console.log(`not proven: ${[...certificate.unverified, ...certificate.limitations].join(", ")}`);
  console.log(`verify_address: ${certificate.status} birth n=${certificate.n} m=${certificate.m} address ${certificate.address} proofs ${certificate.proofs_checked}/${certificate.n + certificate.m}, ${elapsed()} ms`);
}

try { main(); }
catch (error) {
  const failure = error instanceof AddressVerificationError ? error :
    new AddressVerificationError("BAD_INPUT", 2, error instanceof Error ? error.message : "invalid input");
  if (json) console.log(jsonLine({ status: failure.exitCode === 1 ? "FAILED" : "ERROR", error: failure.message, elapsed_ms: elapsed() }));
  else console.error(`verify_address: ${failure.code} (${failure.message})`);
  process.exitCode = failure.exitCode;
}
