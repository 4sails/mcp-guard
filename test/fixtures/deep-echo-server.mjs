#!/usr/bin/env node
// Test fixture: answers every NDJSON request with {ok:true}; for id "deep" it answers with a
// result nested 20,000 levels deep, to check that mcp-guard refuses it without crashing.
import { createInterface } from "node:readline";

createInterface({ input: process.stdin }).on("line", (line) => {
  const msg = JSON.parse(line);
  if (msg.id === undefined) return;
  const result = msg.id === "deep" ? `${"[".repeat(20000)}1${"]".repeat(20000)}` : JSON.stringify({ ok: true });
  process.stdout.write(`{"jsonrpc":"2.0","id":${JSON.stringify(msg.id)},"result":${result}}\n`);
});
