/**
 * `mcp-guard lock`: starts a stdio MCP server once, reads its full `tools/list` (all pages),
 * and pins the tools in the lockfile (tool-pin.mjs). This is the explicit, human approval step
 * for first use and for accepting a changed tool (`--update`). Flagged (possibly poisoned)
 * tools are left unpinned unless `allowFlagged` is set.
 */
import { spawn } from "node:child_process";
import { createFrameParser, encodeFrame, resolveSpawnSpec } from "./proxy.mjs";
import {
  canonicalJson,
  hashToolDefinition,
  isValidToolName,
  loadLockfile,
  scanToolDescription,
  updateLockfile,
} from "./tool-pin.mjs";

const hasOwn = (obj, key) =>
  obj !== null && typeof obj === "object" && Object.prototype.hasOwnProperty.call(obj, key);
function setOwn(obj, key, value) {
  Object.defineProperty(obj, key, { value, enumerable: true, configurable: true, writable: true });
}

/**
 * Runs `command args` as an MCP stdio server, performs `initialize`, and resolves with every
 * tool from `tools/list` (following `nextCursor`). Rejects on timeout or exit.
 */
export function fetchToolsFromStdioServer(command, args = [], { timeoutMs = 30_000 } = {}) {
  return new Promise((resolveTools, reject) => {
    const spec = resolveSpawnSpec(command, args);
    const child = spawn(spec.command, spec.args, { ...spec.options, stdio: ["pipe", "pipe", "ignore"] });
    const tools = [];
    let done = false;
    let nextId = 1;
    const finish = (err) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        child.kill();
      } catch {
        // already gone
      }
      if (err) reject(err);
      else resolveTools(tools);
    };
    const timer = setTimeout(() => finish(new Error(`the server did not answer within ${timeoutMs / 1000}s`)), timeoutMs);
    const send = (msg) => child.stdin.write(encodeFrame(JSON.stringify(msg), "ndjson"));
    const listPage = (cursor) => {
      const id = ++nextId;
      send({ jsonrpc: "2.0", id, method: "tools/list", params: cursor ? { cursor } : {} });
      return id;
    };
    let listId = null;
    const parser = createFrameParser(({ raw }) => {
      let msg;
      try {
        msg = JSON.parse(raw);
      } catch {
        return; // servers sometimes log to stdout
      }
      if (msg.id === 1) {
        if (msg.error) return finish(new Error(`initialize failed (${msg.error.code})`));
        send({ jsonrpc: "2.0", method: "notifications/initialized" });
        listId = listPage(null);
      } else if (msg.id === listId) {
        if (msg.error) return finish(new Error(`tools/list failed (${msg.error.code})`));
        tools.push(...(Array.isArray(msg.result?.tools) ? msg.result.tools : []));
        if (msg.result?.nextCursor) listId = listPage(msg.result.nextCursor);
        else finish(null);
      }
      return undefined;
    });
    child.stdout.on("data", (chunk) => parser.push(chunk));
    child.on("error", (err) => finish(new Error(`could not start the server (${err.code || err.message})`)));
    child.on("exit", (code) => finish(new Error(`the server exited (code ${code}) before listing its tools`)));
    child.stdin.on("error", () => {});
    send({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "mcp-guard-lock", version: "1" } },
    });
  });
}

/**
 * Pins `tools` for `serverId` in `lockfile`. Returns `{ pinned, flagged, changed, removed }`.
 * Refuses (code `ALREADY_PINNED`) when the server already has pins and `update` is false.
 */
export function pinTools(lockfile, serverId, tools, { update = false, allowFlagged = false } = {}) {
  const names = tools.map((t) => t?.name).filter((n) => typeof n === "string");
  const servers = loadLockfile(lockfile).servers;
  const previous = hasOwn(servers, serverId) ? servers[serverId] : null;
  if (previous && !update) {
    const err = new Error(`${serverId} is already pinned in ${lockfile}; re-run with --update to replace its pins.`);
    err.code = "ALREADY_PINNED";
    throw err;
  }
  const pinned = {};
  const flagged = [];
  const definitions = new Map();
  for (const tool of tools) {
    if (!tool || typeof tool.name !== "string" || !tool.name) continue;
    if (!isValidToolName(tool.name)) {
      flagged.push({ name: tool.name, rules: ["INVALID_TOOL_NAME"] });
      continue;
    }
    const c = canonicalJson(tool);
    const prev = definitions.get(tool.name);
    if (prev === undefined) definitions.set(tool.name, c);
    else if (prev !== c) definitions.set(tool.name, null); // conflicting duplicate
  }
  for (const [name] of definitions) {
    if (definitions.get(name) === null) flagged.push({ name, rules: ["TOOL_DUPLICATE_CONFLICT"] });
  }
  for (const tool of tools) {
    if (!tool || typeof tool.name !== "string" || !tool.name || !definitions.has(tool.name)) continue;
    if (definitions.get(tool.name) === null || hasOwn(pinned, tool.name)) continue;
    // Only blocking findings keep a tool out; report-only notes (cross-tool) do not.
    const findings = scanToolDescription(tool, names).filter((f) => f.blocking);
    if (findings.length > 0 && !allowFlagged) {
      flagged.push({ name: tool.name, rules: [...new Set(findings.map((f) => f.ruleId))] });
      continue;
    }
    setOwn(pinned, tool.name, hashToolDefinition(tool));
  }
  const changed = [];
  const removed = [];
  if (previous) {
    for (const [name, hashes] of Object.entries(pinned)) {
      const old = hasOwn(previous.tools, name) ? previous.tools[name] : null;
      if (old) {
        const fields = Object.keys(hashes).filter((f) => old[f] !== hashes[f]);
        if (fields.length > 0) changed.push({ name, fields });
      }
    }
    for (const name of Object.keys(previous.tools ?? {})) if (!hasOwn(pinned, name)) removed.push(name);
  }
  updateLockfile(lockfile, (lock) => {
    setOwn(lock.servers, serverId, { pinnedAt: new Date().toISOString(), tools: pinned });
  });
  return { pinned: Object.keys(pinned), flagged, changed, removed };
}

/** Removes a server's pins (its next run is first use again). Returns whether it existed. */
export function forgetServer(lockfile, serverId) {
  let existed = false;
  updateLockfile(lockfile, (lock) => {
    existed = hasOwn(lock.servers, serverId);
    if (existed) delete lock.servers[serverId];
  });
  return existed;
}
