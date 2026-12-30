#!/usr/bin/env node
/**
 * `npm run demo`: runs the real `mcp-guard proxy` in front of a tiny fake filesystem MCP server
 * (scripts/demo-server.mjs) and plays three tool calls an agent might make:
 *   1. read a file that contains a key: the agent receives a placeholder instead;
 *   2. write a file with a key in it: mcp-guard blocks the call before the server sees it;
 *   3. write a clean file: it goes through unchanged.
 * Values are synthetic. Exits non-zero if any of the three does not behave as described, so CI
 * (which runs this script) keeps the README transcript true.
 */
import { spawn } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SYNTHETIC_KEY = ["sk", "live", "51DemoOnlyNotARealKey00000000000000"].join("_");

const call = (id, name, args) => JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } });

function runProxy(frames) {
  return new Promise((resolveRun, reject) => {
    const child = spawn(
      process.execPath,
      [resolve(ROOT, "bin/mcp-guard.mjs"), "proxy", "--", process.execPath, resolve(ROOT, "scripts/demo-server.mjs")],
      { stdio: ["pipe", "pipe", "pipe"] }
    );
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => {
      stdout += d;
    });
    child.stderr.on("data", (d) => {
      stderr += d;
    });
    child.on("error", reject);
    child.on("close", () => resolveRun({ stdout, stderr }));
    child.stdin.end(frames.map((f) => `${f}\n`).join(""));
  });
}

const { stdout, stderr } = await runProxy([
  call(1, "read_file", { path: ".env" }),
  call(2, "write_file", { path: ".env", content: `STRIPE_KEY=${SYNTHETIC_KEY}\n` }),
  call(3, "write_file", { path: "notes.md", content: "Rotate the Stripe key on Friday.\n" }),
]);
const replies = new Map(
  stdout
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l))
    .map((m) => [m.id, m])
);
const wrote = stderr
  .split("\n")
  .filter((l) => l.startsWith("[demo-server] WROTE "))
  .map((l) => l.slice("[demo-server] WROTE ".length));

const shorten = (s, n = 72) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const lines = [];
const say = (s = "") => lines.push(s);

say("mcp-guard demo: agent <-> mcp-guard proxy <-> fake filesystem MCP server (synthetic values)");
say("");
say("1. agent calls read_file .env");
say(`   server returned:  STRIPE_KEY=${SYNTHETIC_KEY.slice(0, 12)}… (a key)`);
const readText = replies.get(1)?.result?.content?.[0]?.text ?? "(no reply)";
say(`   agent received:   ${readText}`);
say("");
say('2. agent calls write_file .env with "STRIPE_KEY=sk_live_…"');
const blocked = replies.get(2)?.error;
const where = (blocked?.data?.rules ?? []).map((r, i) => `${r} in ${blocked.data.paths[i] ?? "?"}`).join(", ");
say(`   mcp-guard replied: error ${blocked?.code ?? "(none)"} (${where}): "${shorten(blocked?.message ?? "", 60)}"`);
say(`   server received: ${wrote.includes(".env") ? "the write (NOT expected)" : "nothing, so .env is unchanged"}`);
say("");
say("3. agent calls write_file notes.md with ordinary text");
say(`   server wrote: ${wrote.includes("notes.md") ? "notes.md" : "(nothing, NOT expected)"}`);
process.stdout.write(`${lines.join("\n")}\n`);

const ok =
  readText === "STRIPE_KEY=[REDACTED:STRIPE_SECRET_KEY]" &&
  blocked?.code === -32004 &&
  !wrote.includes(".env") &&
  wrote.includes("notes.md");
if (!ok) {
  process.stderr.write("demo: mcp-guard did not behave as described above\n");
  process.exit(1);
}
