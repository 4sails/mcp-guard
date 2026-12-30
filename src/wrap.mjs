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
import { isDeepStrictEqual } from "node:util";
import { redactText } from "./redact.mjs";
import {
  applyTextEdits,
  findMember,
  listJsoncComments,
  parseJsonc,
  parseJsoncTree,
} from "./jsonc.mjs";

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
/**
 * Sets an own property even for names like `__proto__` (a server may be called that, and a
 * plain assignment would change the object's prototype and silently drop the server).
 */
function setOwn(obj, key, value) {
  Object.defineProperty(obj, key, { value, enumerable: true, configurable: true, writable: true });
}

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
        setOwn(nextServers, name, entry);
        continue;
      }
      const replaced = visit(name, entry, serverLabel(name, map));
      setOwn(nextServers, name, replaced ?? entry);
      if (replaced) changedEntries.push({ path: [...map.path, name], entry: replaced });
    }
    next = setAtPath(next, map.path, nextServers);
  }
  return { config: next, serversKey: maps[0].path[maps[0].path.length - 1], changedEntries };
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
    lockfile = null,
  } = options;

  const piiChosen = proxyFlags.some((f) => PII_CHOICE_FLAGS.has(f));
  const noPiiDefaulted = [];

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
    const entryFlags = [...proxyFlags];
    if (lockfile) {
      // Pin under the server's config name: stable across command-line tweaks, unlike the
      // default id derived from the command, and never taken from the server itself.
      entryFlags.push("--lockfile", lockfile, "--server-id", label);
    }
    if (codeServerNoPii && !piiChosen && isCodeServer(entry)) {
      // Not `--no-pii`: that flag would beat a policy's `redaction.redactPii: true`.
      entryFlags.push("--default-no-pii");
      noPiiDefaulted.push(label);
    }
    wrapped.push(label);
    return {
      ...entry,
      command: wrapperCommand,
      args: [...wrapperArgs, "proxy", ...entryFlags, "--", entry.command, ...origArgs],
    };
  });

  return {
    config: out.config,
    serversKey: out.serversKey,
    changedEntries: out.changedEntries,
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
      setOwn(maskedServers, name, { ...entry, env: maskedEnv });
    } else {
      setOwn(maskedServers, name, entry);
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

function getAtPath(value, path) {
  let cur = value;
  for (const key of path) {
    if (!cur || typeof cur !== "object" || !Object.prototype.hasOwnProperty.call(cur, key)) return undefined;
    cur = cur[key];
  }
  return cur;
}

function isSuffix(longer, shorter) {
  if (shorter.length > longer.length) return false;
  const off = longer.length - shorter.length;
  return shorter.every((v, i) => isDeepStrictEqual(v, longer[off + i]));
}

/** Edits that turn the array node `node` (original values `oldArr`) into `newArr`. */
function argsEdits(rawText, node, oldArr, newArr) {
  const items = node.items;
  if (isSuffix(newArr, oldArr)) {
    // wrap: new items go in front; the original items and any comments between them stay.
    const added = newArr.slice(0, newArr.length - oldArr.length).map((a) => JSON.stringify(a));
    if (added.length === 0) return [];
    // No trailing space when the original items start on the next line.
    const sep = items.length === 0 ? "" : /^[ \t]*\r?\n/.test(rawText.slice(node.start + 1)) ? "," : ", ";
    return [{ start: node.start + 1, end: node.start + 1, text: `${added.join(", ")}${sep}` }];
  }
  if (isSuffix(oldArr, newArr)) {
    // unwrap: mcp-guard's own prefix items go; the remaining original items stay as written.
    const k = oldArr.length - newArr.length;
    if (k === 0) return [];
    if (k < items.length) return [{ start: node.start + 1, end: items[k].start, text: "" }];
    let end = items[items.length - 1].end;
    const rest = /^[ \t\r\n]*,/.exec(rawText.slice(end));
    if (rest) end += rest[0].length;
    return [{ start: node.start + 1, end, text: "" }];
  }
  return [{ start: node.start, end: node.end, text: `[${newArr.map((a) => JSON.stringify(a)).join(", ")}]` }];
}

/**
 * Rewrites only the changed servers' `command` and `args` inside the original JSONC text,
 * keeping comments and formatting everywhere else (including comments between `args` items:
 * wrap inserts in front of them, unwrap removes only mcp-guard's own prefix). Returns
 * `{ text, lost }` (`lost` = comments that did not survive), or `null` when the edit cannot be
 * proven correct (the caller then refuses or, with `force`, re-serializes).
 */
function editJsoncPreservingComments(rawText, changedEntries, expectedConfig) {
  let tree;
  let original;
  try {
    tree = parseJsoncTree(rawText);
    original = parseJsonc(rawText).value;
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
    const args = findMember(node, "args");
    const oldArgs = getAtPath(original, [...path, "args"]);
    if (args && args.value.type === "array" && Array.isArray(oldArgs)) {
      edits.push(...argsEdits(rawText, args.value, oldArgs, entry.args));
    } else if (args) {
      edits.push({ start: args.value.start, end: args.value.end, text: `[${entry.args.map((a) => JSON.stringify(a)).join(", ")}]` });
    } else {
      edits.push({
        start: cmd.value.end,
        end: cmd.value.end,
        text: `, "args": [${entry.args.map((a) => JSON.stringify(a)).join(", ")}]`,
      });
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
  // Count comments that did not survive (multiset difference), so messages stay truthful.
  const remaining = new Map();
  for (const c of listJsoncComments(edited)) remaining.set(c, (remaining.get(c) ?? 0) + 1);
  let lost = 0;
  for (const c of listJsoncComments(rawText)) {
    const left = remaining.get(c) ?? 0;
    if (left > 0) remaining.set(c, left - 1);
    else lost++;
  }
  return { text: edited, lost };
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
  const roots = (linkRoots && linkRoots.length > 0 ? linkRoots : [dirname(given), homedir()]).map((r) => ({
    raw: resolve(r),
    real: realOrSelf(r),
  }));
  const insideAnyRoot = (p) => roots.some((r) => isInside(r.real, p));
  // Find the root the given path lies under. Every folder between that root and the file is
  // then checked, so a linked parent (`.cursor -> /elsewhere`) counts as well as a linked file,
  // while links *above* the root (macOS /tmp -> /private/tmp) are absorbed by its real form.
  let holder = roots.find((r) => isInside(r.raw, given)) ?? roots.find((r) => isInside(r.real, given));
  let base = holder ? (isInside(holder.raw, given) ? holder.raw : holder.real) : null;
  if (!holder) {
    // The path may name a root through a different link than the root itself does (root given
    // as /private/tmp/proj, path as /tmp/proj/.cursor/mcp.json). Walk up the path's folders and
    // take the first one whose real path is a root's real path.
    for (let dir = dirname(given); ; dir = dirname(dir)) {
      const real = realOrSelf(dir);
      holder = roots.find((r) => r.real === real) ?? null;
      if (holder) {
        base = dir;
        break;
      }
      if (dirname(dir) === dir) break;
    }
  }
  if (holder) {
    const expected = join(holder.real, relative(base, given));
    const viaLink = realPath !== expected;
    return { realPath, viaLink, outsideRoots: viaLink && !insideAnyRoot(realPath) };
  }
  // A path outside every root (the user named it explicitly): only its own last hop matters.
  const viaLink = realPath !== join(realOrSelf(dirname(given)), basename(given));
  return { realPath, viaLink, outsideRoots: viaLink && !insideAnyRoot(realPath) };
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
    force = false,
    preserveComments = true,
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
  let hasComments;
  try {
    ({ value: parsed, hasComments } = parseJsonc(rawBefore));
  } catch (err) {
    // err.message is position-only (see jsonc.mjs): no file text, which may hold a secret.
    throw new Error(`${filePath}: ${err.message}`);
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
  let commentsLost = 0;
  if (hasComments && result.changed) {
    const total = listJsoncComments(rawBefore).length;
    const edited = preserveComments
      ? editJsoncPreservingComments(rawBefore, result.changedEntries, result.config)
      : null;
    if (edited !== null && edited.lost === 0) {
      textToWrite = edited.text;
      commentsPreserved = true;
    } else {
      // Some (edited.lost) or all comments would go.
      commentsLost = edited !== null ? edited.lost : total;
      commentsPreserved = false;
      if (apply && !force) {
        const err = new Error(
          `${filePath}: ${commentsLost} of ${total} comment(s) could not be kept while rewriting it. ` +
            "Nothing was written. Re-run with --force to write it anyway (the .bak keeps the original)."
        );
        err.code = "JSONC_COMMENTS_WOULD_BE_LOST";
        throw err;
      }
      if (edited !== null) textToWrite = edited.text;
    }
  }

  let backupPath = null;
  if (apply && result.changed) {
    // The backup holds exactly the bytes we parsed, with the original's mode and owner, so
    // a 0600 config with API keys in `env` does not leave a world-readable copy behind.
    backupPath = chooseBackupPath(filePath);
    writeNewFileLike(backupPath, rawBefore, statSync(filePath));
    writeFileAtomically(filePath, textToWrite);
  }

  return {
    ...result,
    hasComments,
    commentsPreserved,
    commentsLost,
    applied: Boolean(apply && result.changed),
    realPath: link.viaLink ? link.realPath : null,
    linkOutsideRoots: link.outsideRoots,
    backupPath,
    diff,
  };
}
