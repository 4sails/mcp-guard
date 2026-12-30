/**
 * Safe, idempotent `mcp-guard wrap` / `unwrap` config transformer for
 * Cursor (.cursor/mcp.json), Claude Desktop (claude_desktop_config.json),
 * Claude Code (.mcp.json, and ~/.claude.json top-level and per-project `mcpServers`),
 * VS Code (.vscode/mcp.json and the user-level mcp.json), and Windsurf.
 *
 * Files are read as JSONC (comments, trailing commas). A file with comments is written by
 * editing only the changed `command` / `args` values in place, so the comments survive; the
 * edited text is re-parsed and must equal the intended config, otherwise the write is refused
 * unless `force` is set (then the file is re-serialized and its comments are lost).
 */
import { copyFileSync, existsSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { redactText } from "./redact.mjs";
import { applyTextEdits, findMember, parseJsonc, parseJsoncTree } from "./jsonc.mjs";

const PKG_VERSION = JSON.parse(
  readFileSync(new URL("../package.json", import.meta.url), "utf8")
).version;

const DEFAULT_WRAPPER_CMD = "npx";
const DEFAULT_WRAPPER_ARGS = ["-y", `@4sails/mcp-guard@${PKG_VERSION}`];

function isPlainObject(v) {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

/**
 * Lists every MCP server map in a client config: the top-level `mcpServers` (or VS Code's
 * `servers`) and, for Claude Code's `~/.claude.json`, each `projects[<path>].mcpServers`
 * (where `claude mcp add` writes by default). Each entry is
 * `{ path: string[], project: string | null, servers: object }`.
 * Shared by `doctor`, `setup` and `wrap` so all three see the same servers.
 */
export function listServerMaps(config) {
  if (!isPlainObject(config)) {
    throw new Error("Invalid MCP config: root must be a JSON object.");
  }
  const maps = [];
  if (isPlainObject(config.mcpServers)) {
    maps.push({ path: ["mcpServers"], project: null, servers: config.mcpServers });
  } else if (isPlainObject(config.servers)) {
    maps.push({ path: ["servers"], project: null, servers: config.servers });
  }
  if (isPlainObject(config.projects)) {
    for (const [projectPath, project] of Object.entries(config.projects)) {
      if (isPlainObject(project) && isPlainObject(project.mcpServers)) {
        maps.push({ path: ["projects", projectPath, "mcpServers"], project: projectPath, servers: project.mcpServers });
      }
    }
  }
  return maps;
}

function serverLabel(name, map) {
  return map.project === null ? name : `${name} (project ${map.project})`;
}

function requireServerMaps(config) {
  const maps = listServerMaps(config);
  if (maps.length === 0) {
    throw new Error('Invalid MCP config: expected a top-level "mcpServers" or "servers" object.');
  }
  return maps;
}

/** Returns a copy of `config` with the value at `path` replaced (copies only along the path). */
function setAtPath(config, path, value) {
  if (path.length === 0) return value;
  const [head, ...rest] = path;
  return { ...config, [head]: setAtPath(config[head], rest, value) };
}

function transformServerMaps(config, options, visit) {
  const { servers = null } = options;
  const maps = requireServerMaps(config);
  const filterSet = servers && servers.length > 0 ? new Set(servers) : null;
  let next = config;
  const changedEntries = [];
  for (const map of maps) {
    const nextServers = {};
    for (const [name, entry] of Object.entries(map.servers)) {
      if (filterSet && !filterSet.has(name)) {
        nextServers[name] = entry;
        continue;
      }
      const replaced = visit(name, entry, serverLabel(name, map));
      nextServers[name] = replaced ?? entry;
      if (replaced) changedEntries.push({ path: [...map.path, name], entry: replaced });
    }
    next = setAtPath(next, map.path, nextServers);
  }
  return { config: next, serversKey: maps[0].path[maps[0].path.length - 1], changedEntries };
}

/**
 * Detects whether a stdio server entry is already wrapped by `mcp-guard proxy`.
 */
export function isWrappedServer(entry) {
  if (!entry || typeof entry !== "object") return false;
  if (typeof entry.command !== "string" || !Array.isArray(entry.args)) return false;

  const sepIdx = entry.args.indexOf("--");
  if (sepIdx === -1 || sepIdx + 1 >= entry.args.length) return false;

  const beforeSep = entry.args.slice(0, sepIdx);
  if (!beforeSep.includes("proxy")) return false;

  const cmd = entry.command.toLowerCase();
  if (cmd.endsWith("mcp-guard") || cmd.endsWith("mcp-guard.mjs") || cmd.endsWith("mcp-guard.cmd")) {
    return true;
  }
  if (
    beforeSep.some(
      (a) =>
        typeof a === "string" &&
        (a === "@4sails/mcp-guard" ||
          a.startsWith("@4sails/mcp-guard@") ||
          a.endsWith("mcp-guard.mjs") ||
          a.endsWith("mcp-guard.cmd") ||
          a.endsWith("mcp-guard"))
    )
  ) {
    return true;
  }
  return false;
}

/**
 * Purely transforms an MCP config object by wrapping stdio server entries with `mcp-guard proxy`.
 * Idempotent: already-wrapped entries and remote HTTP/SSE (`url`) entries are left untouched.
 */
export function wrapMcpConfig(config, options = {}) {
  const {
    wrapperCommand = DEFAULT_WRAPPER_CMD,
    wrapperArgs = DEFAULT_WRAPPER_ARGS,
    proxyFlags = [],
    servers = null,
  } = options;

  const wrapped = [];
  const alreadyWrapped = [];
  const skipped = [];

  const out = transformServerMaps(config, { servers }, (name, entry, label) => {
    if (!entry || typeof entry !== "object" || typeof entry.command !== "string") {
      skipped.push({ name: label, reason: "non_stdio_server" });
      return null;
    }
    if (isWrappedServer(entry)) {
      alreadyWrapped.push(label);
      return null;
    }
    const origArgs = Array.isArray(entry.args) ? entry.args : [];
    wrapped.push(label);
    return {
      ...entry,
      command: wrapperCommand,
      args: [...wrapperArgs, "proxy", ...proxyFlags, "--", entry.command, ...origArgs],
    };
  });

  return {
    config: out.config,
    serversKey: out.serversKey,
    changedEntries: out.changedEntries,
    wrapped,
    alreadyWrapped,
    skipped,
    changed: wrapped.length > 0,
  };
}

/**
 * Purely reverts wrapped `mcp-guard proxy` entries back to their original `command` and `args`.
 */
export function unwrapMcpConfig(config, options = {}) {
  const { servers = null } = options;
  const unwrapped = [];
  const notWrapped = [];
  const skipped = [];

  const out = transformServerMaps(config, { servers }, (name, entry, label) => {
    if (!entry || typeof entry !== "object" || typeof entry.command !== "string") {
      skipped.push({ name: label, reason: "non_stdio_server" });
      return null;
    }
    if (!isWrappedServer(entry)) {
      notWrapped.push(label);
      return null;
    }
    const sepIdx = entry.args.indexOf("--");
    unwrapped.push(label);
    return {
      ...entry,
      command: entry.args[sepIdx + 1],
      args: entry.args.slice(sepIdx + 2),
    };
  });

  return {
    config: out.config,
    serversKey: out.serversKey,
    changedEntries: out.changedEntries,
    unwrapped,
    notWrapped,
    skipped,
    changed: unwrapped.length > 0,
  };
}

/**
 * Produces a concise readable line diff between two formatted JSON strings (zero deps).
 */
export function formatJsonDiff(beforeText, afterText, label = "mcp.json") {
  if (beforeText === afterText) return "";
  const a = beforeText.replace(/\r\n/g, "\n").split("\n");
  const b = afterText.replace(/\r\n/g, "\n").split("\n");

  const lines = [`--- a/${label}`, `+++ b/${label}`];
  let i = 0;
  let j = 0;

  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) {
      lines.push(`  ${a[i]}`);
      i++;
      j++;
      continue;
    }

    // Look ahead within a small window to resynchronize cleanly
    let foundA = -1;
    let foundB = -1;
    for (let look = 1; look <= 16; look++) {
      if (foundB === -1 && j + look < b.length && i < a.length && a[i] === b[j + look]) {
        foundB = j + look;
      }
      if (foundA === -1 && i + look < a.length && j < b.length && a[i + look] === b[j]) {
        foundA = i + look;
      }
      if (foundA !== -1 || foundB !== -1) break;
    }

    if (foundB !== -1 && (foundA === -1 || foundB - j <= foundA - i)) {
      while (j < foundB) {
        lines.push(`+ ${b[j]}`);
        j++;
      }
    } else if (foundA !== -1) {
      while (i < foundA) {
        lines.push(`- ${a[i]}`);
        i++;
      }
    } else {
      if (i < a.length) {
        lines.push(`- ${a[i]}`);
        i++;
      }
      if (j < b.length) {
        lines.push(`+ ${b[j]}`);
        j++;
      }
    }
  }

  return `${lines.join("\n")}\n`;
}

function chooseBackupPath(filePath) {
  const simple = `${filePath}.bak`;
  if (!existsSync(simple)) return simple;
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  return `${filePath}.${stamp}.bak`;
}

const ENV_PLACEHOLDER_RE = /^\$\{[^}]+\}$/;

function maskEnvValues(servers) {
  const maskedServers = {};
  for (const [name, entry] of Object.entries(servers)) {
    if (entry && typeof entry === "object" && isPlainObject(entry.env)) {
      const maskedEnv = {};
      for (const [k, v] of Object.entries(entry.env)) {
        if (typeof v === "string" && v.length > 0 && !ENV_PLACEHOLDER_RE.test(v.trim())) {
          maskedEnv[k] = "[REDACTED:ENV_SECRET]";
        } else {
          maskedEnv[k] = v;
        }
      }
      maskedServers[name] = { ...entry, env: maskedEnv };
    } else {
      maskedServers[name] = entry;
    }
  }
  return maskedServers;
}

function maskConfigSecretsForDiff(config) {
  let masked = config;
  for (const map of listServerMaps(config)) {
    masked = setAtPath(masked, map.path, maskEnvValues(map.servers));
  }
  return masked;
}

/**
 * Rewrites only the changed servers' `command` and `args` values inside the original JSONC
 * text, keeping comments and formatting everywhere else. Returns the new text, or `null` when
 * the edit cannot be proven correct (the caller then refuses or, with `force`, re-serializes).
 */
function editJsoncPreservingComments(rawText, changedEntries, expectedConfig) {
  let tree;
  try {
    tree = parseJsoncTree(rawText);
  } catch {
    return null;
  }
  const edits = [];
  for (const { path, entry } of changedEntries) {
    let node = tree;
    for (const key of path) {
      const member = findMember(node, key);
      if (!member) return null;
      node = member.value;
    }
    if (node.type !== "object") return null;
    const cmd = findMember(node, "command");
    if (!cmd) return null;
    edits.push({ start: cmd.value.start, end: cmd.value.end, text: JSON.stringify(entry.command) });
    const argsText = `[${entry.args.map((a) => JSON.stringify(a)).join(", ")}]`;
    const args = findMember(node, "args");
    if (args) {
      edits.push({ start: args.value.start, end: args.value.end, text: argsText });
    } else {
      edits.push({ start: cmd.value.end, end: cmd.value.end, text: `, "args": ${argsText}` });
    }
  }
  let edited;
  try {
    edited = applyTextEdits(rawText, edits);
    // Proof: the edited text must parse to exactly the config we meant to write.
    if (!isDeepStrictEqual(parseJsonc(edited).value, expectedConfig)) return null;
  } catch {
    return null;
  }
  return edited;
}

function writeFileAtomically(filePath, content) {
  const tmpPath = `${filePath}.tmp-${process.pid}-${Date.now()}`;
  try {
    writeFileSync(tmpPath, content, "utf8");
    renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      rmSync(tmpPath, { force: true });
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
}

/**
 * Reads an MCP config file, computes wrap/unwrap transformation + diff,
 * and if `options.apply` is true, creates a `.bak` backup before writing atomically.
 * By default (`maskSecrets: true`), plaintext `env` values and inline secrets are masked
 * in the returned `diff` string without mutating the actual written config.
 */
export function applyMcpConfigTransform(filePath, mode, options = {}) {
  const {
    apply = false,
    maskSecrets = true,
    force = false,
    preserveComments = true,
    ...transformOpts
  } = options;
  const rawBefore = readFileSync(filePath, "utf8");
  let parsed;
  let hasComments;
  try {
    ({ value: parsed, hasComments } = parseJsonc(rawBefore));
  } catch (err) {
    throw new Error(`Invalid JSON in ${filePath}: ${err.message}`);
  }

  const result =
    mode === "wrap"
      ? wrapMcpConfig(parsed, transformOpts)
      : unwrapMcpConfig(parsed, transformOpts);

  const formattedAfter = `${JSON.stringify(result.config, null, 2)}\n`;

  let diffBeforeText;
  let diffAfterText;
  if (maskSecrets) {
    const maskedBefore = maskConfigSecretsForDiff(parsed);
    const maskedAfter = maskConfigSecretsForDiff(result.config);
    diffBeforeText = redactText(`${JSON.stringify(maskedBefore, null, 2)}\n`, { redactPii: false }).text;
    diffAfterText = redactText(`${JSON.stringify(maskedAfter, null, 2)}\n`, { redactPii: false }).text;
  } else {
    diffBeforeText = `${JSON.stringify(parsed, null, 2)}\n`;
    diffAfterText = formattedAfter;
  }
  const diff = formatJsonDiff(diffBeforeText, diffAfterText, filePath);

  // Files with comments: edit in place so the comments survive; never drop them silently.
  let textToWrite = formattedAfter;
  let commentsPreserved = null;
  if (hasComments && result.changed) {
    const edited = preserveComments
      ? editJsoncPreservingComments(rawBefore, result.changedEntries, result.config)
      : null;
    if (edited !== null) {
      textToWrite = edited;
      commentsPreserved = true;
    } else if (force) {
      commentsPreserved = false;
    } else if (apply) {
      const err = new Error(
        `${filePath} contains comments that mcp-guard could not keep while rewriting it. ` +
          "Nothing was written. Re-run with --force to rewrite it without comments (the .bak keeps the original)."
      );
      err.code = "JSONC_COMMENTS_WOULD_BE_LOST";
      throw err;
    } else {
      commentsPreserved = false;
    }
  }

  let backupPath = null;
  if (apply && result.changed) {
    backupPath = chooseBackupPath(filePath);
    copyFileSync(filePath, backupPath);
    writeFileAtomically(filePath, textToWrite);
  }

  return {
    ...result,
    hasComments,
    commentsPreserved,
    applied: Boolean(apply && result.changed),
    backupPath,
    diff,
  };
}
