/**
 * Safe, idempotent `mcp-guard wrap` / `unwrap` config transformer for
 * Cursor (.cursor/mcp.json), Claude Desktop (claude_desktop_config.json),
 * Claude Code (.mcp.json), and VS Code (.vscode/mcp.json).
 */
import { copyFileSync, existsSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { redactText } from "./redact.mjs";

const PKG_VERSION = JSON.parse(
  readFileSync(new URL("../package.json", import.meta.url), "utf8")
).version;

const DEFAULT_WRAPPER_CMD = "npx";
const DEFAULT_WRAPPER_ARGS = ["-y", `@4sails/mcp-guard@${PKG_VERSION}`];

function findServersKey(config) {
  if (!config || typeof config !== "object" || Array.isArray(config)) {
    throw new Error("Invalid MCP config: root must be a JSON object.");
  }
  if (config.mcpServers && typeof config.mcpServers === "object" && !Array.isArray(config.mcpServers)) {
    return "mcpServers";
  }
  if (config.servers && typeof config.servers === "object" && !Array.isArray(config.servers)) {
    return "servers";
  }
  throw new Error('Invalid MCP config: expected a top-level "mcpServers" or "servers" object.');
}

// Servers whose tools read and write files or repositories. PII redaction on their results
// puts placeholders such as [REDACTED:EMAIL_ADDRESS] into file contents the agent then edits
// and writes back, so `wrap` gives them `--default-no-pii` (secrets stay redacted, writes
// carrying secrets or placeholders are blocked, and a policy's `redactPii` still wins).
const CODE_SERVER_PACKAGES = [
  "@modelcontextprotocol/server-filesystem",
  "@modelcontextprotocol/server-git",
  "mcp-server-git",
  "mcp_server_git",
  "mcp-server-filesystem",
  "@wonderwhy-er/desktop-commander",
  "desktop-commander",
  "@cyanheads/git-mcp-server",
];
const PII_CHOICE_FLAGS = new Set([
  "--no-pii",
  "--pseudonymize-pii",
  "--rehydrate-outbound-pii",
  "--redact-outbound-pii",
]);

function packageNameOf(token) {
  let t = String(token).trim().toLowerCase();
  // Python `pkg==1.2` / `pkg>=1.2`, npm `pkg@1.2` (but keep the leading @ of a scope).
  t = t.replace(/[=<>~!]=?.*$/, "");
  const at = t.indexOf("@", 1);
  if (at !== -1) t = t.slice(0, at);
  return t;
}

/**
 * True when a stdio server entry runs a known filesystem/git/code server (by package or module
 * name anywhere in `command` / `args`, ignoring versions and paths).
 */
export function isCodeServer(entry) {
  if (!entry || typeof entry !== "object" || typeof entry.command !== "string") return false;
  const tokens = [entry.command, ...(Array.isArray(entry.args) ? entry.args : [])];
  for (const raw of tokens) {
    if (typeof raw !== "string" || raw.startsWith("-")) continue;
    const name = packageNameOf(raw);
    const base = name.split(/[\\/]/).pop();
    for (const pkg of CODE_SERVER_PACKAGES) {
      if (name === pkg || base === pkg || (pkg.includes("/") && name.endsWith(pkg))) return true;
    }
  }
  return false;
}

/**
 * The note `wrap` and `setup` print for servers that got `--default-no-pii`, or `null`.
 * `optOut` names how to turn it off in that command (`--keep-pii`).
 */
export function formatCodeServerNote(names, optOut = "--keep-pii") {
  if (!Array.isArray(names) || names.length === 0) return null;
  return (
    `Note: ${names.join(", ")} look like filesystem/git/code servers, so PII redaction off by default ` +
    "for them (PII placeholders in file contents would be written back into your files). Secrets are " +
    "still redacted, writes carrying secrets are blocked, and a policy's redaction.redactPii still wins. " +
    `Use ${optOut} to keep PII redaction on them.`
  );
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
    codeServerNoPii = true,
  } = options;

  const serversKey = findServersKey(config);
  const piiChosen = proxyFlags.some((f) => PII_CHOICE_FLAGS.has(f));
  const noPiiDefaulted = [];
  const filterSet = servers && servers.length > 0 ? new Set(servers) : null;

  const wrapped = [];
  const alreadyWrapped = [];
  const skipped = [];
  const nextServers = {};

  for (const [name, entry] of Object.entries(config[serversKey])) {
    if (filterSet && !filterSet.has(name)) {
      nextServers[name] = entry;
      continue;
    }
    if (!entry || typeof entry !== "object" || typeof entry.command !== "string") {
      skipped.push({ name, reason: "non_stdio_server" });
      nextServers[name] = entry;
      continue;
    }
    if (isWrappedServer(entry)) {
      alreadyWrapped.push(name);
      nextServers[name] = entry;
      continue;
    }

    const origArgs = Array.isArray(entry.args) ? entry.args : [];
    const entryFlags = [...proxyFlags];
    if (codeServerNoPii && !piiChosen && isCodeServer(entry)) {
      // Not `--no-pii`: that flag would beat a policy's `redaction.redactPii: true`.
      entryFlags.push("--default-no-pii");
      noPiiDefaulted.push(name);
    }
    nextServers[name] = {
      ...entry,
      command: wrapperCommand,
      args: [...wrapperArgs, "proxy", ...entryFlags, "--", entry.command, ...origArgs],
    };
    wrapped.push(name);
  }

  return {
    config: {
      ...config,
      [serversKey]: nextServers,
    },
    serversKey,
    wrapped,
    alreadyWrapped,
    skipped,
    noPiiDefaulted,
    changed: wrapped.length > 0,
  };
}

/**
 * Purely reverts wrapped `mcp-guard proxy` entries back to their original `command` and `args`.
 */
export function unwrapMcpConfig(config, options = {}) {
  const { servers = null } = options;
  const serversKey = findServersKey(config);
  const filterSet = servers && servers.length > 0 ? new Set(servers) : null;

  const unwrapped = [];
  const notWrapped = [];
  const skipped = [];
  const nextServers = {};

  for (const [name, entry] of Object.entries(config[serversKey])) {
    if (filterSet && !filterSet.has(name)) {
      nextServers[name] = entry;
      continue;
    }
    if (!entry || typeof entry !== "object" || typeof entry.command !== "string") {
      skipped.push({ name, reason: "non_stdio_server" });
      nextServers[name] = entry;
      continue;
    }
    if (!isWrappedServer(entry)) {
      notWrapped.push(name);
      nextServers[name] = entry;
      continue;
    }

    const sepIdx = entry.args.indexOf("--");
    const origCmd = entry.args[sepIdx + 1];
    const origArgs = entry.args.slice(sepIdx + 2);
    nextServers[name] = {
      ...entry,
      command: origCmd,
      args: origArgs,
    };
    unwrapped.push(name);
  }

  return {
    config: {
      ...config,
      [serversKey]: nextServers,
    },
    serversKey,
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

function maskConfigSecretsForDiff(config, serversKey) {
  const servers = config[serversKey];
  if (!servers || typeof servers !== "object") return config;
  const maskedServers = {};
  for (const [name, entry] of Object.entries(servers)) {
    if (entry && typeof entry === "object" && entry.env && typeof entry.env === "object" && !Array.isArray(entry.env)) {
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
  return { ...config, [serversKey]: maskedServers };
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
  const { apply = false, maskSecrets = true, ...transformOpts } = options;
  const rawBefore = readFileSync(filePath, "utf8");
  let parsed;
  try {
    parsed = JSON.parse(rawBefore);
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
    const maskedBefore = maskConfigSecretsForDiff(parsed, result.serversKey);
    const maskedAfter = maskConfigSecretsForDiff(result.config, result.serversKey);
    diffBeforeText = redactText(`${JSON.stringify(maskedBefore, null, 2)}\n`, { redactPii: false }).text;
    diffAfterText = redactText(`${JSON.stringify(maskedAfter, null, 2)}\n`, { redactPii: false }).text;
  } else {
    diffBeforeText = `${JSON.stringify(parsed, null, 2)}\n`;
    diffAfterText = formattedAfter;
  }
  const diff = formatJsonDiff(diffBeforeText, diffAfterText, filePath);

  let backupPath = null;
  if (apply && result.changed) {
    backupPath = chooseBackupPath(filePath);
    copyFileSync(filePath, backupPath);
    writeFileAtomically(filePath, formattedAfter);
  }

  return {
    ...result,
    applied: Boolean(apply && result.changed),
    backupPath,
    diff,
  };
}
