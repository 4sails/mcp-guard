#!/usr/bin/env node
/**
 * A tiny fake "filesystem" MCP server for `npm run demo`. It speaks NDJSON JSON-RPC on
 * stdin/stdout, serves one file whose content holds a synthetic Stripe-style key, and reports
 * on stderr every write it actually receives, so the demo can show what got through mcp-guard.
 * All values are synthetic; nothing here talks to a network or touches the disk.
 */
import { createInterface } from "node:readline";

// Built from parts so secret scanners do not flag this file; it is not a real key.
const SYNTHETIC_KEY = ["sk", "live", "51DemoOnlyNotARealKey00000000000000"].join("_");

const rl = createInterface({ input: process.stdin });
rl.on("line", (line) => {
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    return;
  }
  const reply = (result) => process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id: msg.id, result })}\n`);
  const name = msg.params?.name;
  if (msg.method === "tools/call" && name === "read_file") {
    reply({ content: [{ type: "text", text: `STRIPE_KEY=${SYNTHETIC_KEY}` }] });
  } else if (msg.method === "tools/call" && name === "write_file") {
    const path = String(msg.params?.arguments?.path ?? "");
    process.stderr.write(`[demo-server] WROTE ${path}\n`);
    reply({ content: [{ type: "text", text: `wrote ${path}` }] });
  } else if (msg.id !== undefined) {
    reply({});
  }
});
