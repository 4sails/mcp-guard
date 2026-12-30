// Regression tests: a frame nested ~20,000 levels deep (from the agent or from a server) made
// the recursive redaction walk overflow the stack and the stdio proxy process exit, ending the
// session. Over-deep frames must be refused cleanly, in both directions, and the session go on.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { PassThrough } from "node:stream";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { inspectFrame } from "../src/proxy.mjs";
import { redactPayload, startHttpProxy, DEFAULT_MAX_FRAME_DEPTH } from "../src/index.mjs";
import { parseJsoncTree } from "../src/jsonc.mjs";

const CLI_PATH = resolve(dirname(fileURLToPath(import.meta.url)), "../bin/mcp-guard.mjs");
const KEY = ["ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].join("_");

const nest = (n, inner) => "[".repeat(n) + inner + "]".repeat(n);
const deepCall = (id, n, inner = JSON.stringify(KEY)) =>
  `{"jsonrpc":"2.0","id":${JSON.stringify(id)},"method":"tools/call","params":{"name":"w","arguments":{"c":${nest(n, inner)}}}}`;

test("inspectFrame refuses a 20k-deep agent->mcp tool call with a JSON-RPC error, without throwing", () => {
  const res = inspectFrame(deepCall(1, 20000), "agent->mcp", {});
  assert.equal(res.action, "too_deep");
  assert.equal(res.output, null);
  const reply = JSON.parse(res.repliesToClient[0]);
  assert.equal(reply.id, 1);
  assert.equal(reply.error.code, -32005);
  assert.match(reply.error.message, /nested too deeply/);
  assert.ok(!res.repliesToClient[0].includes(KEY));
});

test("inspectFrame refuses 20k-deep mcp->agent responses, server requests and notifications", () => {
  const resp = inspectFrame(`{"jsonrpc":"2.0","id":7,"result":{"x":${nest(20000, JSON.stringify(KEY))}}}`, "mcp->agent", {});
  assert.equal(resp.action, "too_deep");
  const toAgent = JSON.parse(resp.output);
  assert.equal(toAgent.id, 7);
  assert.equal(toAgent.error.code, -32005);
  assert.ok(!resp.output.includes(KEY));

  const req = inspectFrame(`{"jsonrpc":"2.0","id":"s1","method":"sampling/createMessage","params":{"x":${nest(20000, "1")}}}`, "mcp->agent", {});
  assert.equal(req.output, null);
  assert.equal(JSON.parse(req.repliesToUpstream[0]).error.code, -32005);

  const note = inspectFrame(`{"jsonrpc":"2.0","method":"notifications/message","params":{"x":${nest(20000, "1")}}}`, "mcp->agent", {});
  assert.equal(note.output, null);
  assert.equal(note.repliesToUpstream.length, 0);

  // Unparseable or id-less deep text is dropped, never forwarded raw.
  const junk = inspectFrame(nest(20000, `"${KEY}"`).slice(0, -5), "mcp->agent", {});
  assert.equal(junk.output, null);
});

test("frames just under the limit are still fully scanned (no silent depth cut-off)", () => {
  const n = DEFAULT_MAX_FRAME_DEPTH - 10;
  assert.equal(inspectFrame(deepCall(2, n), "agent->mcp", {}).action, "secret_blocked");
  // A placeholder nested 100 levels deep used to be skipped (the old scan stopped at 64).
  assert.equal(inspectFrame(deepCall(3, 100, '"[REDACTED:GITHUB_TOKEN]"'), "agent->mcp", {}).action, "secret_blocked");
  const inbound = inspectFrame(`{"jsonrpc":"2.0","id":4,"result":${nest(n, JSON.stringify(KEY))}}`, "mcp->agent", {});
  assert.ok(!inbound.output.includes(KEY));
});

test("the walkers themselves refuse over-deep input with a typed error, not a stack overflow", () => {
  let deep = "x";
  for (let i = 0; i < 20000; i++) deep = [deep];
  assert.throws(() => redactPayload(deep), (err) => err.code === "FRAME_TOO_DEEP");
  assert.throws(() => parseJsoncTree(nest(20000, "1")), (err) => err instanceof SyntaxError && !(err instanceof RangeError));
});

function runProxy(upstreamArgs, frames) {
  return new Promise((resolveRun, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, "proxy", "--", process.execPath, ...upstreamArgs], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => {
      stdout += d;
    });
    child.stderr.on("data", (d) => {
      stderr += d;
    });
    child.on("error", reject);
    child.on("close", (code) => resolveRun({ code, stdout, stderr }));
    child.stdin.end(frames.map((f) => `${f}\n`).join(""));
  });
}

const ECHO_SERVER = resolve(dirname(fileURLToPath(import.meta.url)), "fixtures/deep-echo-server.mjs");

test("stdio proxy survives a 20k-deep frame in each direction and keeps serving", async () => {
  const normal = (id) => `{"jsonrpc":"2.0","id":${JSON.stringify(id)},"method":"tools/call","params":{"name":"read","arguments":{}}}`;
  const r = await runProxy([ECHO_SERVER], [deepCall("in", 20000), normal("deep"), normal("after")]);
  const replies = new Map(r.stdout.trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)).map((m) => [m.id, m]));
  assert.equal(replies.get("in")?.error?.code, -32005, r.stdout + r.stderr);
  assert.equal(replies.get("deep")?.error?.code, -32005, "the deep server response becomes an error for the agent");
  assert.deepEqual(replies.get("after")?.result, { ok: true }, "the session goes on");
  assert.doesNotMatch(r.stderr, /RangeError|Maximum call stack/);
  assert.match(r.stderr, /too_deep/);
});

test("http-proxy answers a 20k-deep request locally and never reaches upstream", async () => {
  let calls = 0;
  const handle = await startHttpProxy({
    upstream: "https://mcp.example.com/mcp",
    port: 0,
    stderr: new PassThrough(),
    fetchImpl: async () => {
      calls++;
      return new Response('{"jsonrpc":"2.0","id":1,"result":{}}', { status: 200, headers: { "content-type": "application/json" } });
    },
  });
  try {
    const res = await fetch(`${handle.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: deepCall(9, 20000),
    });
    assert.equal(res.status, 200);
    assert.equal((await res.json()).error.code, -32005);
    assert.equal(calls, 0);
  } finally {
    await handle.close();
  }
});

test("CLI scan and the UI playground reject an over-deep payload cleanly", async () => {
  const { mkdtempSync, writeFileSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { spawnSync } = await import("node:child_process");
  const { startUiServer } = await import("../src/index.mjs");
  const dir = mkdtempSync(join(tmpdir(), "mcp-guard-deep-scan-"));
  try {
    const file = join(dir, "deep.json");
    writeFileSync(file, `{"a":${nest(20000, "1")}}`);
    const r = spawnSync(process.execPath, [CLI_PATH, "scan", file], { encoding: "utf8" });
    assert.equal(r.status, 2);
    assert.match(r.stderr, /nested more than \d+ levels/);
    assert.doesNotMatch(r.stderr, /at |RangeError/);

    const ui = await startUiServer({ port: 0, homeDir: dir, cwd: dir, platform: "linux", env: {}, stderr: new PassThrough() });
    try {
      const res = await fetch(`${ui.url}/api/playground`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: `{"payload":${nest(20000, "1")}}`,
      });
      assert.equal(res.status, 400);
      assert.match((await res.json()).error, /nested too deeply/);
    } finally {
      await ui.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
