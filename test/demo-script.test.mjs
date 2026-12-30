// Keeps the README's demo transcript honest: `npm run demo` must really show an inbound secret
// being redacted and an outbound secret-carrying write being blocked before the server sees it.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

test("npm run demo shows inbound redaction and an outbound block through the real proxy", () => {
  const r = spawnSync(process.execPath, [resolve(ROOT, "scripts/demo.mjs")], { cwd: ROOT, encoding: "utf8", timeout: 20000 });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const out = r.stdout;
  // 1. inbound: the server returned a key, the agent saw a placeholder
  assert.match(out, /server returned:\s+STRIPE_KEY=sk_live_/);
  assert.match(out, /agent received:\s+STRIPE_KEY=\[REDACTED:STRIPE_SECRET_KEY\]/);
  // 2. outbound: the write carrying a key was refused and never reached the server
  assert.match(out, /mcp-guard replied: error -32004/);
  assert.match(out, /server received: nothing/);
  // 3. a clean write still goes through
  assert.match(out, /server wrote: notes\.md/);
  // The demo key is synthetic and the agent-side lines never show it.
  for (const line of out.split("\n").filter((l) => l.includes("agent received") || l.includes("mcp-guard replied"))) {
    assert.ok(!/sk_live_[0-9A-Za-z]{10,}/.test(line), line);
  }
});

test("the README's demo block is exactly what `npm run demo` prints", async () => {
  const { readFileSync } = await import("node:fs");
  const readme = readFileSync(resolve(ROOT, "README.md"), "utf8").replace(/\r\n/g, "\n");
  const m = /```text\n\$ npm run demo\n([\s\S]*?)```/.exec(readme);
  assert.ok(m, "README must contain a ```text block starting with `$ npm run demo`");
  const r = spawnSync(process.execPath, [resolve(ROOT, "scripts/demo.mjs")], { cwd: ROOT, encoding: "utf8", timeout: 20000 });
  assert.equal(r.status, 0, r.stderr);
  // The demo prints no timings or paths; only line endings are normalised.
  assert.equal(m[1], r.stdout.replace(/\r\n/g, "\n"));
});

test("the packaged `mcp-guard demo` subcommand runs and shows redaction (README, Docker and Homebrew use it)", () => {
  const r = spawnSync(process.execPath, [resolve(ROOT, "bin/mcp-guard.mjs"), "demo"], { encoding: "utf8", timeout: 20000 });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /Secrets & PII redacted: [1-9]/, "Homebrew's formula test greps this line");
  assert.match(r.stdout, /\[REDACTED:STRIPE_SECRET_KEY\]/);
  assert.match(r.stdout, /Prompt-injection alerts: [1-9]/);
  assert.match(r.stdout, /ACL dropped facts: \S/);
});
