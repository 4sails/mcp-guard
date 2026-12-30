import test from "node:test";
import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import {
  redactText,
  detectPromptInjection,
  SECRET_RULES,
  PII_RULES,
  INJECTION_PATTERNS,
} from "../src/index.mjs";

// 50 ms on 50 KB. Under V8 coverage instrumentation (the CI coverage job), hand-written scanning
// loops run several times slower while native regex does not, so that job allows 3x; every
// other job enforces 50 ms. A super-linear path would blow far past either.
const MAX_RULE_MS = process.env.NODE_V8_COVERAGE ? 150 : 50;

test("ReDoS guard: every secret, PII, and injection rule stays linear (<50ms) on 50KB adversarial inputs", () => {
  const beginHeader = ["-----BEGIN", "PRIVATE KEY-----"].join(" ");
  const adversarialPayloads = [
    `${beginHeader}\n`.repeat(1500),
    `postgres://${"a".repeat(20000)}:${"b".repeat(20000)}`,
    `api_key=${"a".repeat(40000)}`,
    `${"123-456-".repeat(6000)}`,
    `${"ignore all the your previous ".repeat(1500)}warning`,
    `${"curl ".repeat(5000)}${"x".repeat(20000)}`,
    `<system ${"a=b ".repeat(10000)}`,
    `sk-${"a".repeat(45000)}`,
    `${"user@sub.".repeat(5000)}com`,
    `${"4111-1111-".repeat(5000)}`,
    `${"4111 1111 ".repeat(5000)}`,
    `${"123-45-".repeat(6000)}`,
    `${"DE89 3704 ".repeat(5000)}`,
    // De-obfuscation views (src/deobfuscate.mjs): decodable runs, escapes, spacing, invisible and
    // full-width characters, lookalikes, nested encodings, and the anchor gates.
    "A".repeat(50000),
    "QUFB".repeat(12500),
    "%41".repeat(16000),
    "41".repeat(25000),
    "\\x41".repeat(12000),
    "a ".repeat(25000),
    "a|".repeat(25000),
    "a\u200b".repeat(25000),
    "\uFF41".repeat(50000),
    "\u0430".repeat(50000),
    "=".repeat(50000),
    `${"%".repeat(25000)}${"4".repeat(25000)}`,
    Buffer.from(Buffer.from(Buffer.from("A".repeat(20000)).toString("base64")).toString("base64")).toString("base64").slice(0, 50000),
    "%69%67%6E%6F%72%65+".repeat(2700),
    "yek ".repeat(12500),
    "://a:b@".repeat(7000),
    // Review round: wrapped base64, separated hex, hex dumps, mixed alphabets.
    "QUFBQUFBQUFBQUFBQUFB\n".repeat(2500),
    "QUFB ".repeat(10000),
    "0x41,".repeat(10000),
    "41 ".repeat(16000),
    "41:".repeat(16000),
    "00000000  41 41 41 41 41 41 41 41  41 41 41 41 41 41 41 41  |AAAAAAAAAAAAAAAA|\n".repeat(650),
    "00000000: 4141 4141 4141 4141 4141 4141 4141 4141  AAAAAAAAAAAAAAAA\n".repeat(750),
    "a+b/c-d_".repeat(6000),
  ];

  for (const input of adversarialPayloads) {
    const t0 = performance.now();
    redactText(input, { redactPii: true });
    const redactMs = performance.now() - t0;
    assert.ok(
      redactMs < MAX_RULE_MS,
      `redactText took ${redactMs.toFixed(1)}ms on adversarial input (prefix: ${input.slice(0, 32)})`
    );

    const t1 = performance.now();
    detectPromptInjection(input, { threshold: "low" });
    const injectMs = performance.now() - t1;
    assert.ok(
      injectMs < MAX_RULE_MS,
      `detectPromptInjection took ${injectMs.toFixed(1)}ms on adversarial input (prefix: ${input.slice(0, 32)})`
    );
  }

  // Sanity check that rules were actually exercised
  assert.ok(SECRET_RULES.length >= 15);
  assert.ok(PII_RULES.length >= 2);
  assert.ok(INJECTION_PATTERNS.length >= 7);
});
