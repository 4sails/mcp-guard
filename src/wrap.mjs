/**
 * Safe, idempotent `mcp-guard wrap` / `unwrap` config transformer for
 * Cursor (.cursor/mcp.json), Claude Desktop (claude_desktop_config.json),
 * Claude Code (.mcp.json), and VS Code (.vscode/mcp.json).
 */
import {
  closeSync,
  existsSync,
  fchmodSync,
  fchownSync,
  fsyncSync,
  lstatSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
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

  const serversKey = findServersKey(config);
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
    nextServers[name] = {
      ...entry,
      command: wrapperCommand,
      args: [...wrapperArgs, "proxy", ...proxyFlags, "--", entry.command, ...origArgs],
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

function pathExistsNoFollow(p) {
  try {
    lstatSync(p);
    return true;
  } catch {
    return false;
  }
}

function chooseBackupPath(filePath) {
  // lstat, not exists: a dangling `.bak` symlink must be skipped, never written through.
  const simple = `${filePath}.bak`;
  if (!pathExistsNoFollow(simple)) return simple;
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

/**
 * Creates `filePath` exclusively (`wx`, so an existing file or planted symlink is never
 * followed) and writes `content` with the permission bits and, where the OS lets us, the
 * owner of `meta` (an `fs.Stats`). `fchmod` runs after `open` because the open mode is
 * filtered by the umask; a 0600 config must never come back 0644.
 */
function writeNewFileLike(filePath, content, meta) {
  const perm = meta.mode & 0o7777;
  const fd = openSync(filePath, "wx", perm & 0o777);
  try {
    if (process.platform !== "win32") {
      fchmodSync(fd, perm);
      const myUid = typeof process.getuid === "function" ? process.getuid() : -1;
      const myGid = typeof process.getgid === "function" ? process.getgid() : -1;
      if (meta.uid !== myUid || meta.gid !== myGid) {
        try {
          fchownSync(fd, meta.uid, meta.gid);
        } catch {
          // Only root may give a file away; a non-root user writing a file they can already
          // write keeps their own ownership, which is the best that can be done.
        }
      }
    }
    writeSync(fd, content, null, "utf8");
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

/**
 * Atomically replaces the file `filePath` points to. Symlinks are resolved first so the real
 * file is updated and the link is left in place (dotfile managers keep configs this way);
 * the temp file lives next to the real file so the rename never crosses a filesystem.
 * Mode and owner are copied from the file being replaced.
 */
function writeFileAtomically(filePath, content) {
  const targetPath = realpathSync(filePath);
  const meta = statSync(targetPath);
  const tmpPath = `${targetPath}.tmp-${process.pid}-${Date.now()}`;
  try {
    writeNewFileLike(tmpPath, content, meta);
    renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      rmSync(tmpPath, { force: true });
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
  return targetPath;
}

function realOrSelf(p) {
  try {
    return realpathSync(p);
  } catch {
    return resolve(p);
  }
}

function isInside(root, p) {
  const rel = relative(root, p);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

/**
 * Resolves where a config path really points. When it goes through a symlink, the target must
 * lie under one of `linkRoots` (by default the config's own folder and the user's home), so a
 * project that ships `.mcp.json -> /somewhere/else.json` cannot make `wrap` rewrite a file
 * outside the project. Returns `{ realPath, viaLink, outsideRoots }`.
 */
function resolveLinkTarget(filePath, linkRoots) {
  const given = resolve(filePath);
  const realPath = realpathSync(given);
  // Compare against the real form of the link's own folder, so /tmp vs /private/tmp (macOS)
  // or a symlinked parent directory alone does not count as "through a link".
  const viaLink = realPath !== join(realOrSelf(dirname(given)), basename(given));
  if (!viaLink) return { realPath, viaLink: false, outsideRoots: false };
  const roots = (linkRoots && linkRoots.length > 0 ? linkRoots : [dirname(given), homedir()]).map(realOrSelf);
  return { realPath, viaLink: true, outsideRoots: !roots.some((r) => isInside(r, realPath)) };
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
    followLinks = false,
    linkRoots = null,
    ...transformOpts
  } = options;
  const link = resolveLinkTarget(filePath, linkRoots);
  if (apply && link.outsideRoots && !followLinks) {
    const err = new Error(
      `${filePath} is a symlink to ${link.realPath}, which is outside this project and your home folder. ` +
        "Nothing was written. Re-run with --follow-links if you really want to change that file."
    );
    err.code = "SYMLINK_OUTSIDE_ROOT";
    throw err;
  }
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
    // The backup holds exactly the bytes we parsed, with the original's mode and owner, so
    // a 0600 config with API keys in `env` does not leave a world-readable copy behind.
    backupPath = chooseBackupPath(filePath);
    writeNewFileLike(backupPath, rawBefore, statSync(filePath));
    writeFileAtomically(filePath, formattedAfter);
  }

  return {
    ...result,
    applied: Boolean(apply && result.changed),
    realPath: link.viaLink ? link.realPath : null,
    linkOutsideRoots: link.outsideRoots,
    backupPath,
    diff,
  };
}
