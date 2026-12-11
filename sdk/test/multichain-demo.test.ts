// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { spendDigest, callsHash, type Address } from "../src/index.js";

test("the offline CLI verifies both births and distinguishes the two spend domains", { timeout: 240000 }, () => {
  const script = fileURLToPath(new URL("../examples/multichain-pq-7579-demo.ts", import.meta.url));
  const result = execFileSync(process.execPath, ["--import", "tsx", script, "--offline", "--seed", "0x01"], {
    cwd: fileURLToPath(new URL("..", import.meta.url)), encoding: "utf8", timeout: 235000,
  });
  const report = JSON.parse(result) as { mode: string; proofMode: string; hybrid: Address; native: Address;
    hybridBytes: number; nativeBytes: number; hybridProofs: number; nativeProofs: number;
    chainIds: number[]; chainBoundSpends: string[]; livePillars: number; gas?: unknown };
  assert.equal(report.mode, "offline");
  assert.equal(report.proofMode, "all");
  assert.equal(report.livePillars, 0);
  assert.equal(report.gas, undefined);
  assert.doesNotMatch(result, /DEMO_COMPLETE/);
  assert.match(report.hybrid, /^0x[0-9a-f]{40}$/);
  assert.match(report.native, /^0x[0-9a-f]{40}$/);
  assert.notEqual(report.hybrid, report.native);
  assert.equal(report.nativeBytes, 23916);
  assert.ok(report.hybridBytes > 3 * 7889);
  assert.deepEqual([report.hybridProofs, report.nativeProofs], [6, 3]);
  assert.deepEqual(report.chainIds, [31337, 31338]);
  const calls = [{ to: "0x000000000000000000000000000000000000abcd", value: 1n, minCallGas: 30000, data: "0x" }] as const;
  const expected = report.chainIds.map(id => spendDigest(report.hybrid, id, 0, 1800604800n, callsHash(calls)));
  assert.deepEqual(report.chainBoundSpends, expected);
  assert.notEqual(expected[0], expected[1]);
});
