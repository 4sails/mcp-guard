// security-reviewer, mcp-guard PR #72 (obfuscation detection, issue #41), reviewed at fb46a73.
// Each test is a finding and fails on fb46a73. Synthetic secrets only.
// Run: MCP_GUARD_SRC=/path/to/mcp-guard/src/index.mjs node --test review_security_72.test.mjs
// (or copy into test/ and drop the env var).
import test from "node:test";
import assert from "node:assert/strict";

const src = new URL("../src/index.mjs", import.meta.url).href;
// Timing ratios are not meaningful under V8 coverage instrumentation (the CI coverage job runs the
// suite that way); the other CI jobs and local runs enforce them.
const UNDER_COVERAGE = Boolean(process.env.NODE_V8_COVERAGE);
const { redactText, redactPayload, inspectFrame } = await import(src);

const AWS = ["AKIA", "Q7ZP4M2XK9LR3TNB"].join("");
const GH = ["ghp_", "Zk3Qm9Xr2Lp7Vw4Ty8Nb6Hc1Jd5Fs0Ga3Ke9"].join("");
const b64 = (s) => Buffer.from(s).toString("base64");
const hex = (s) => Buffer.from(s).toString("hex");
const wrap = (s, cols, eol = "\n") => s.replace(new RegExp(`(.{${cols}})`, "g"), `$1${eol}`);
const outboundCall = (args) =>
  JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "write_file", arguments: args } });

// Finding 1 (high): line-wrapped base64, the default output of GNU `base64` (76), MIME (76) and
// PEM/`openssl base64` (64). A secret whose encoding spans a line break is never decoded.
const creds = `[default]\naws_access_key_id = ${AWS}\nnote: ${"x".repeat(30)} github ${GH}`;
test("F1 76-column wrapped base64 hides a token that spans a line break", () => {
  const r = redactText(wrap(b64(creds), 76));
  assert.ok(r.findings.some((f) => f.ruleId === "GITHUB_TOKEN"), "GITHUB_TOKEN not found");
  assert.ok(!Buffer.from(r.text.replace(/\s+/g, ""), "base64").toString("latin1").includes(GH), "token recoverable");
});
test("F1 64-column (PEM) wrapped base64 hides an AWS key", () => {
  assert.ok(redactText(wrap(b64(creds), 64)).findings.some((f) => f.ruleId === "AWS_ACCESS_KEY"));
});
test("F1 outbound tool call with 64-column wrapped base64 is blocked with -32004", () => {
  const r = inspectFrame(outboundCall({ content: wrap(b64(creds), 64) }), "agent->mcp", {});
  assert.equal(r.action, "secret_blocked");
});

// Finding 2 (medium): SPACED_RUN_RE overflows V8's regexp backtrack stack on a spaced run of
// ~12 MiB, under the 16 MiB frame cap. The frame is refused (inspect_failed); before this PR, and
// with detectObfuscation:false, it is forwarded.
test("F2 a 12 MiB single-character CSV does not throw in the spaced-out finder", () => {
  const s = "0,1,".repeat(12 * 262144);
  assert.doesNotThrow(() => redactText(s));
});

// Finding 3 (medium): the 2M split-window budget is spent by ~64 KiB of input (each field costs
// ~35x its length in window characters), after which a split secret fails open.
test("F3 split secret after ~64 KiB of hint fields is still found", () => {
  const fields = Array.from({ length: 1000 }, () => "key=" + "abcdefghij".repeat(6));
  assert.ok(JSON.stringify(fields).length < 70 * 1024);
  fields.push(GH.slice(0, 20), GH.slice(20));
  assert.ok(redactPayload(fields).findings.some((f) => f.ruleId === "GITHUB_TOKEN"));
});

// Finding 4 (medium): hex with separators, the shape of `xxd`, `hexdump -C` and colon dumps.
test("F4 space- and colon-separated hex hides an AWS key", () => {
  assert.ok(redactText(`x ${hex(AWS).replace(/(..)/g, "$1 ")} y`).findings.length > 0, "spaces");
  assert.ok(redactText(`x ${hex(AWS).replace(/(..)/g, "$1:")} y`).findings.length > 0, "colons");
});

// Finding 5 (medium): invisible characters and combining marks outside the hand-picked ranges,
// although docs/obfuscation.md says invisible characters and combining marks are covered.
for (const [name, cp] of [
  ["HANGUL FILLER U+3164", "\u3164"], ["HANGUL CHOSEONG FILLER U+115F", "\u115F"],
  ["KHMER VOWEL INHERENT AQ U+17B4", "\u17B4"], ["MONGOLIAN FVS1 U+180B", "\u180B"],
  ["COMBINING U+1AB0", "\u1AB0"], ["COMBINING U+1DC0", "\u1DC0"], ["COMBINING KEYCAP U+20E3", "\u20E3"],
]) {
  test(`F5 AWS key interleaved with ${name} is found`, () => {
    assert.ok(redactText(`x ${[...AWS].join(cp)} y`).findings.some((f) => f.ruleId === "AWS_ACCESS_KEY"));
  });
}

// Finding 6 (medium): the Unicode view of ordinary Cyrillic text (а, е, о, р, с are in the
// confusables map) costs ~7x the plain pass and ~90 bytes per character.
test("F6 16 MiB of Cyrillic prose redacts in under 3x the plain-pass time", { skip: UNDER_COVERAGE }, () => {
  const s = "Привіт світ, як справи? ".repeat(700_000);
  let t = performance.now(); redactText(s, { detectObfuscation: false }); const off = performance.now() - t;
  t = performance.now(); redactText(s); const on = performance.now() - t;
  assert.ok(on < 3 * off + 200, `on ${on.toFixed(0)} ms vs off ${off.toFixed(0)} ms`);
});

// Low (listed): mixed base64 alphabets, which Node's decoder accepts.
test("L1 base64 mixing + / and - _ is decoded (Node decodes it)", () => {
  const mixed = b64("key " + GH + "??>>").replace("/", "_");
  assert.ok(Buffer.from(mixed, "base64").toString().includes(GH));
  assert.ok(redactText(`v ${mixed} w`).findings.some((f) => f.ruleId === "GITHUB_TOKEN"));
});
// Low (listed): split across the MCP content array, the canonical tool-result shape.
test("L2 a token split across two text content items is found", () => {
  const r = redactPayload({ content: [{ type: "text", text: AWS.slice(0, 10) }, { type: "text", text: AWS.slice(10) }] });
  assert.ok(r.findings.length > 0);
});

// --- Additional cases for the fixes above (coder, review round). ---
const hexdumpC = (s) => {
  const b = Buffer.from(s);
  const lines = [];
  for (let o = 0; o < b.length; o += 16) {
    const row = [...b.subarray(o, o + 16)].map((x) => x.toString(16).padStart(2, "0"));
    const left = row.slice(0, 8).join(" ");
    const right = row.slice(8).join(" ");
    const ascii = [...b.subarray(o, o + 16)].map((x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : ".")).join("");
    lines.push(`${o.toString(16).padStart(8, "0")}  ${left.padEnd(23)}  ${right.padEnd(23)}  |${ascii}|`);
  }
  lines.push(b.length.toString(16).padStart(8, "0"));
  return lines.join("\n");
};
const xxd = (s) => {
  const b = Buffer.from(s);
  const lines = [];
  for (let o = 0; o < b.length; o += 16) {
    const chunk = b.subarray(o, o + 16);
    const groups = [];
    for (let g = 0; g < chunk.length; g += 2) groups.push(chunk.subarray(g, g + 2).toString("hex"));
    const ascii = [...chunk].map((x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : ".")).join("");
    lines.push(`${o.toString(16).padStart(8, "0")}: ${groups.join(" ").padEnd(39)}  ${ascii}`);
  }
  return lines.join("\n");
};

test("F1 CRLF and groups-of-4 wrapped base64 are decoded; redaction covers the whole block", () => {
  const block = wrap(b64(creds), 76, "\r\n");
  const r = redactText(`before\r\n${block}\r\nafter`);
  assert.ok(r.findings.some((f) => f.ruleId === "GITHUB_TOKEN"));
  assert.ok(r.text.startsWith("before\r\n[REDACTED:") && r.text.endsWith("\r\nafter"), JSON.stringify(r.text.slice(0, 80)));
  assert.equal(r.text.split("\n").length, 3, "no wrapped line of the block is left behind");
  const grouped = b64(`id ${AWS} ok`).replace(/(.{4})(?=.)/g, "$1 ");
  assert.ok(redactText(`x ${grouped} y`).findings.some((f) => f.ruleId === "AWS_ACCESS_KEY"));
  // A four-letter word before a token is not part of it.
  const plain = redactText(`see blob ${b64(GH)} end`);
  assert.equal(plain.text, "see blob [REDACTED:GITHUB_TOKEN] end");
  assert.equal(plain.findings.length, 1);
});

test("F4 0x-prefixed, xxd and hexdump -C layouts are decoded", () => {
  const ox = [...Buffer.from(AWS)].map((x) => `0x${x.toString(16)}`).join(",");
  assert.ok(redactText(`bytes = {${ox}}`).findings.some((f) => f.ruleId === "AWS_ACCESS_KEY"), "0x,");
  const oxs = [...Buffer.from(AWS)].map((x) => `0x${x.toString(16)}`).join(", ");
  assert.ok(redactText(`bytes = {${oxs}}`).findings.some((f) => f.ruleId === "AWS_ACCESS_KEY"), "0x, ");
  for (const [name, dump] of [["hexdump -C", hexdumpC(creds)], ["xxd", xxd(creds)]]) {
    const r = redactText(`$ dump\n${dump}\n$`);
    assert.ok(r.findings.some((f) => f.ruleId === "GITHUB_TOKEN"), `${name}: ${JSON.stringify(r.findings.map((f) => f.ruleId))}`);
    assert.ok(!r.text.includes(GH.slice(-8)), `${name}: text column leaks the tail`);
  }
  // Ordinary numbers in sequence are not a hex dump.
  assert.deepEqual(redactText("scores: 10 20 30 40 50 60 70 80 90 99").findings, []);
});

test("L2 both content items of a split token are redacted", () => {
  const r = redactPayload({ content: [{ type: "text", text: AWS.slice(0, 10) }, { type: "text", text: AWS.slice(10) }, { type: "text", text: "done here" }] });
  assert.deepEqual(r.sanitized.content.map((c) => c.text), ["[REDACTED:AWS_ACCESS_KEY]", "[REDACTED:AWS_ACCESS_KEY]", "done here"]);
  assert.deepEqual(r.findings[0].relatedPaths, ["content[0].text", "content[1].text"]);
});

test("F6 Indic and CJK prose with combining marks stays cheap", { skip: UNDER_COVERAGE }, () => {
  const s = "नमस्ते दुनिया, आप कैसे हैं? ".repeat(600_000);
  let t = performance.now(); redactText(s, { detectObfuscation: false }); const off = performance.now() - t;
  t = performance.now(); redactText(s); const on = performance.now() - t;
  assert.ok(on < 3 * off + 200, `on ${on.toFixed(0)} ms vs off ${off.toFixed(0)} ms`);
});

// Split budget (lead decision): the first 512 KiB of a payload's sibling strings, counted once
// per field; past that split detection stops (documented fail-open) and the cost stays bounded.
test("F3 split budget: found within the first 512 KiB, not past it, worst case bounded", { skip: UNDER_COVERAGE }, () => {
  const hintFields = (n) => Array.from({ length: n }, () => "key=" + "abcdefghij".repeat(6));
  const within = [...hintFields(7900), GH.slice(0, 20), GH.slice(20)]; // ~494 KiB before the split
  assert.ok(redactPayload(within).findings.some((f) => f.ruleId === "GITHUB_TOKEN" && f.obfuscation === "split"));
  const past = [...hintFields(8400), GH.slice(0, 20), GH.slice(20)]; // ~525 KiB before the split
  assert.ok(!redactPayload(past).findings.some((f) => f.obfuscation === "split"), "budget is 512 KiB, as documented");
  const worst = hintFields(31000); // ~1.9 MiB of fields that all pass the anchor gate
  const t0 = performance.now();
  redactPayload(worst);
  const ms = performance.now() - t0;
  assert.ok(ms < 3000, `worst-case split pass took ${ms.toFixed(0)} ms`);
});
