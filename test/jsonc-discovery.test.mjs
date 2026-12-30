// Regression tests for JSONC configs and discovery gaps:
// - `wrap --auto` aborted on a VS Code .vscode/mcp.json with comments (VS Code allows JSONC)
//   and skipped every later config, after earlier ones had already been written;
// - `setup` silently left such a file out;
// - discovery missed Claude Code's per-project `projects[*].mcpServers` in ~/.claude.json
//   (where `claude mcp add` writes by default) and VS Code's user-level mcp.json.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { PassThrough } from "node:stream";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  applyMcpConfigTransform,
  discoverMcpConfigs,
  isWrappedServer,
  runDoctor,
  runSetupWizard,
} from "../src/index.mjs";
import { parseJsonc } from "../src/jsonc.mjs";

const CLI_PATH = resolve(dirname(fileURLToPath(import.meta.url)), "../bin/mcp-guard.mjs");

const VSCODE_JSONC = `{
  // Servers for this repo. Keep the token in an input, never inline.
  "inputs": [
    { "type": "promptString", "id": "gh", "password": true, }, // trailing comma is fine in VS Code
  ],
  "servers": {
    /* the filesystem server, scoped to the repo */
    "fs": {
      "type": "stdio",
      "command": "npx", // pinned below
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "\${workspaceFolder}"],
    },
    "docs": { "command": "node" }, // no args on purpose: "//" inside strings must survive
    "remote": { "type": "http", "url": "https://example.com/mcp" },
  },
}
`;

function tmp() {
  return mkdtempSync(join(tmpdir(), "mcp-guard-jsonc-"));
}

test("parseJsonc reads comments and trailing commas but not comment-like text in strings", () => {
  const { value, hasComments, hasTrailingCommas } = parseJsonc(VSCODE_JSONC);
  assert.equal(hasComments, true);
  assert.equal(hasTrailingCommas, true);
  assert.deepEqual(value.servers.fs.args, ["-y", "@modelcontextprotocol/server-filesystem", "${workspaceFolder}"]);
  assert.equal(value.servers.remote.url, "https://example.com/mcp");
  const tricky = parseJsonc('{"a": "http://x/*not a comment*/", "b": "say \\"//\\"", /* c */ "c": [1,2,],}');
  assert.deepEqual(tricky.value, { a: "http://x/*not a comment*/", b: 'say "//"', c: [1, 2] });
  assert.throws(() => parseJsonc('{"a": 1 /* unterminated'), SyntaxError);
  assert.throws(() => parseJsonc("{bad"), SyntaxError);
});

test("wrap/unwrap --apply on a commented .vscode/mcp.json keeps every comment", () => {
  const dir = tmp();
  try {
    const cfg = join(dir, "mcp.json");
    writeFileSync(cfg, VSCODE_JSONC);
    const res = applyMcpConfigTransform(cfg, "wrap", { apply: true });
    assert.equal(res.applied, true);
    assert.equal(res.commentsPreserved, true);
    assert.deepEqual(res.wrapped.sort(), ["docs", "fs"]);
    const after = readFileSync(cfg, "utf8");
    for (const comment of [
      "// Servers for this repo.",
      "/* the filesystem server, scoped to the repo */",
      "// pinned below",
      '// no args on purpose: "//" inside strings must survive',
      "// trailing comma is fine in VS Code",
    ]) {
      assert.ok(after.includes(comment), `comment lost: ${comment}`);
    }
    const parsed = parseJsonc(after).value;
    assert.equal(isWrappedServer(parsed.servers.fs), true);
    assert.equal(isWrappedServer(parsed.servers.docs), true);
    assert.equal(parsed.servers.remote.url, "https://example.com/mcp");
    assert.equal(readFileSync(res.backupPath, "utf8"), VSCODE_JSONC);

    const back = applyMcpConfigTransform(cfg, "unwrap", { apply: true });
    assert.equal(back.applied, true);
    const restored = parseJsonc(readFileSync(cfg, "utf8")).value;
    const expected = parseJsonc(VSCODE_JSONC).value;
    // unwrap always writes an args array (as for plain JSON), so "docs" comes back with args: [].
    expected.servers.docs.args = [];
    assert.deepEqual(restored, expected);
    assert.ok(readFileSync(cfg, "utf8").includes("// pinned below"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a commented file whose comments cannot be kept is refused unless force is set", () => {
  const dir = tmp();
  try {
    const cfg = join(dir, "mcp.json");
    writeFileSync(cfg, VSCODE_JSONC);
    assert.throws(
      () => applyMcpConfigTransform(cfg, "wrap", { apply: true, preserveComments: false }),
      (err) => err.code === "JSONC_COMMENTS_WOULD_BE_LOST" && /--force/.test(err.message)
    );
    assert.equal(readFileSync(cfg, "utf8"), VSCODE_JSONC, "nothing may be written");
    assert.equal(existsSync(`${cfg}.bak`), false);

    const forced = applyMcpConfigTransform(cfg, "wrap", { apply: true, preserveComments: false, force: true });
    assert.equal(forced.applied, true);
    assert.equal(forced.commentsPreserved, false);
    assert.equal(isWrappedServer(JSON.parse(readFileSync(cfg, "utf8")).servers.fs), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

function claudeJson() {
  return {
    numStartups: 7,
    tipsHistory: { "new-user-warmup": 1 },
    mcpServers: { user1: { command: "npx", args: ["-y", "user-server"] } },
    projects: {
      "/work/app": {
        allowedTools: [],
        mcpServers: { local1: { command: "uvx", args: ["mcp-server-git"] } },
      },
      "/work/empty": { allowedTools: [] },
    },
  };
}

test("discovery and doctor see Claude Code per-project servers in ~/.claude.json", () => {
  const dir = tmp();
  try {
    const home = join(dir, "home");
    mkdirSync(home, { recursive: true });
    const onlyProjects = claudeJson();
    delete onlyProjects.mcpServers;
    writeFileSync(join(home, ".claude.json"), JSON.stringify(onlyProjects));
    const found = discoverMcpConfigs({ homeDir: home, cwd: dir, platform: "linux", env: {}, onlyExisting: true });
    assert.ok(found.some((c) => c.path === join(home, ".claude.json")), "projects-only ~/.claude.json must be discovered");

    const report = runDoctor({ homeDir: home, cwd: dir, platform: "linux", env: {} });
    const cfg = report.configs.find((c) => c.path === join(home, ".claude.json"));
    assert.ok(cfg && cfg.valid);
    assert.equal(cfg.unwrapped.length, 1);
    assert.match(cfg.unwrapped[0], /local1/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("wrap --apply on ~/.claude.json wraps user and per-project servers and keeps other keys", () => {
  const dir = tmp();
  try {
    const file = join(dir, ".claude.json");
    writeFileSync(file, JSON.stringify(claudeJson(), null, 2));
    const res = applyMcpConfigTransform(file, "wrap", { apply: true });
    assert.equal(res.wrapped.length, 2);
    const after = JSON.parse(readFileSync(file, "utf8"));
    assert.equal(isWrappedServer(after.mcpServers.user1), true);
    assert.equal(isWrappedServer(after.projects["/work/app"].mcpServers.local1), true);
    assert.equal(after.numStartups, 7);
    assert.deepEqual(after.tipsHistory, { "new-user-warmup": 1 });
    assert.deepEqual(after.projects["/work/empty"], { allowedTools: [] });

    const back = applyMcpConfigTransform(file, "unwrap", { apply: true });
    assert.equal(back.unwrapped.length, 2);
    assert.deepEqual(JSON.parse(readFileSync(file, "utf8")), claudeJson());
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("discovery includes VS Code's user-level mcp.json on Linux, macOS and Windows", () => {
  const home = "/h";
  const paths = (platform, env = {}) =>
    discoverMcpConfigs({ homeDir: home, cwd: "/c", platform, env }).map((c) => c.path);
  assert.ok(paths("linux").includes(resolve("/h/.config/Code/User/mcp.json")));
  assert.ok(paths("linux", { XDG_CONFIG_HOME: "/x" }).includes(resolve("/x/Code/User/mcp.json")));
  assert.ok(paths("darwin").includes(resolve("/h/Library/Application Support/Code/User/mcp.json")));
  assert.ok(paths("win32", { APPDATA: "/h/AppData/Roaming" }).includes(resolve("/h/AppData/Roaming/Code/User/mcp.json")));
});

function runCli(args, { cwd, home }) {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      cwd,
      env: {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        XDG_CONFIG_HOME: join(home, ".config"),
        APPDATA: join(home, "AppData", "Roaming"),
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => {
      stdout += d.toString("utf8");
    });
    child.stderr.on("data", (d) => {
      stderr += d.toString("utf8");
    });
    child.on("error", reject);
    child.on("close", (code) => resolvePromise({ code, stdout, stderr }));
  });
}

test("CLI wrap --auto --apply reports a broken file and still processes every other config", async () => {
  const dir = tmp();
  try {
    const home = join(dir, "home");
    const cwd = join(dir, "project");
    mkdirSync(join(cwd, ".cursor"), { recursive: true });
    mkdirSync(join(cwd, ".vscode"), { recursive: true });
    mkdirSync(join(home, ".cursor"), { recursive: true });
    // VS Code's user-level config lives in a different place on each OS.
    const vsUserDir =
      process.platform === "darwin"
        ? join(home, "Library", "Application Support", "Code", "User")
        : process.platform === "win32"
          ? join(home, "AppData", "Roaming", "Code", "User")
          : join(home, ".config", "Code", "User");
    mkdirSync(vsUserDir, { recursive: true });
    // Discovery order: project Cursor (broken) comes first.
    writeFileSync(join(cwd, ".cursor", "mcp.json"), "{bad");
    writeFileSync(join(cwd, ".vscode", "mcp.json"), VSCODE_JSONC);
    writeFileSync(join(home, ".cursor", "mcp.json"), JSON.stringify({ mcpServers: { g: { command: "npx", args: ["g"] } } }));
    writeFileSync(join(vsUserDir, "mcp.json"), `{ // user\n "servers": { "u": { "command": "npx" } } }\n`);
    writeFileSync(join(home, ".claude.json"), JSON.stringify(claudeJson()));

    const r = await runCli(["wrap", "--auto", "--apply", "--global"], { cwd, home });
    assert.equal(r.code, 2, "a failed file must make the exit code non-zero");
    assert.match(r.stderr, /\.cursor[\\/]mcp\.json/);
    assert.match(r.stderr, /1 of 5 config file\(s\) could not be processed/);
    assert.equal(readFileSync(join(cwd, ".cursor", "mcp.json"), "utf8"), "{bad");

    const vs = readFileSync(join(cwd, ".vscode", "mcp.json"), "utf8");
    assert.ok(vs.includes("// pinned below"));
    assert.equal(isWrappedServer(parseJsonc(vs).value.servers.fs), true);
    assert.equal(isWrappedServer(JSON.parse(readFileSync(join(home, ".cursor", "mcp.json"), "utf8")).mcpServers.g), true);
    const user = readFileSync(join(vsUserDir, "mcp.json"), "utf8");
    assert.ok(user.includes("// user"));
    assert.equal(isWrappedServer(parseJsonc(user).value.servers.u), true);
    const cj = JSON.parse(readFileSync(join(home, ".claude.json"), "utf8"));
    assert.equal(isWrappedServer(cj.projects["/work/app"].mcpServers.local1), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("setup lists and wraps a commented .vscode/mcp.json and reports unreadable configs", async () => {
  const dir = tmp();
  try {
    const home = join(dir, "home");
    const cwd = join(dir, "project");
    mkdirSync(join(cwd, ".vscode"), { recursive: true });
    mkdirSync(join(cwd, ".cursor"), { recursive: true });
    mkdirSync(home, { recursive: true });
    writeFileSync(join(cwd, ".vscode", "mcp.json"), VSCODE_JSONC);
    writeFileSync(join(cwd, ".cursor", "mcp.json"), "{bad");

    const input = new PassThrough();
    const output = new PassThrough();
    let out = "";
    output.on("data", (c) => {
      out += c.toString("utf8");
    });
    input.end("\nn\ny\n");
    const res = await runSetupWizard({
      input,
      output,
      homeDir: home,
      cwd,
      platform: "linux",
      env: {},
      interactive: true,
    });
    assert.equal(res.applied, true);
    assert.ok(res.wrappedFiles.some((f) => f.path === join(cwd, ".vscode", "mcp.json")));
    assert.match(out, /\.cursor[\\/]mcp\.json \[SKIPPED: Invalid JSON/);
    const vs = readFileSync(join(cwd, ".vscode", "mcp.json"), "utf8");
    assert.ok(vs.includes("/* the filesystem server, scoped to the repo */"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("comments inside a rewritten args array are kept by wrap; unwrap refuses to drop one without force", () => {
  const dir = tmp();
  try {
    const cfg = join(dir, "mcp.json");
    const text = '{\n  // servers\n  "mcpServers": {\n    "fs": { "command": "npx", "args": [\n      "-y", // pinned package\n      "srv"\n    ] }\n  }\n}\n';
    writeFileSync(cfg, text);
    const res = applyMcpConfigTransform(cfg, "wrap", { apply: true, wrapperCommand: "mcp-guard", wrapperArgs: [] });
    assert.equal(res.commentsPreserved, true);
    assert.equal(res.commentsLost, 0);
    const after = readFileSync(cfg, "utf8");
    assert.ok(after.includes("// pinned package"), after);
    assert.deepEqual(parseJsonc(after).value.mcpServers.fs.args, ["proxy", "--", "npx", "-y", "srv"]);

    // unwrap keeps the comment between original args
    const back = applyMcpConfigTransform(cfg, "unwrap", { apply: true });
    assert.equal(back.commentsPreserved, true);
    assert.ok(readFileSync(cfg, "utf8").includes("// pinned package"));
    assert.deepEqual(parseJsonc(readFileSync(cfg, "utf8")).value.mcpServers.fs.args, ["-y", "srv"]);

    // A comment the user put inside mcp-guard's own prefix would be removed by unwrap: refuse.
    const prefixed = '{ "mcpServers": { "fs": { "command": "mcp-guard", "args": ["proxy", /* mine */ "--", "npx", "x"] } } }';
    writeFileSync(cfg, prefixed);
    assert.throws(
      () => applyMcpConfigTransform(cfg, "unwrap", { apply: true }),
      (err) => err.code === "JSONC_COMMENTS_WOULD_BE_LOST"
    );
    assert.equal(readFileSync(cfg, "utf8"), prefixed);
    const forced = applyMcpConfigTransform(cfg, "unwrap", { apply: true, force: true });
    assert.equal(forced.commentsLost, 1);
    assert.equal(forced.commentsPreserved, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("JSONC errors give line and column only, never file text; empty-element commas are rejected", () => {
  const token = ["ghp", "abcdefghijklmnopqrstuvwxyz0123456789"].join("_");
  for (const text of [`{"env":{"TOKEN":"${token}"} x}`, `{"a": "${token}" "b": 1}`, `[1,,]`, `{,}`, `{"k": "${token}`]) {
    assert.throws(
      () => parseJsonc(text),
      (err) => {
        assert.ok(err instanceof SyntaxError);
        assert.match(err.message, /line \d+, column \d+/);
        assert.ok(!err.message.includes("ghp_"), err.message);
        assert.ok(!err.message.includes('"'), `no quoted file text: ${err.message}`);
        return true;
      },
      text
    );
  }
  assert.match(
    (() => {
      try {
        parseJsonc('// c\n{\n  "a": 1\n  "b": 2\n}');
      } catch (e) {
        return e.message;
      }
      return "";
    })(),
    /line 4, column 3/
  );
});

test("setup's SKIPPED line and doctor never echo file text from an unreadable config", async () => {
  const dir = tmp();
  try {
    const home = join(dir, "home");
    const cwd = join(dir, "project");
    mkdirSync(join(cwd, ".cursor"), { recursive: true });
    mkdirSync(home, { recursive: true });
    const token = ["ghp", "abcdefghijklmnopqrstuvwxyz0123456789"].join("_");
    writeFileSync(join(cwd, ".cursor", "mcp.json"), `{"mcpServers":{"g":{"command":"npx","env":{"T":"${token}"}} x}}`);
    const report = runDoctor({ homeDir: home, cwd, platform: "linux", env: {} });
    assert.ok(!JSON.stringify(report).includes("ghp_"));
    const input = new PassThrough();
    const output = new PassThrough();
    let out = "";
    output.on("data", (c) => {
      out += c.toString("utf8");
    });
    input.end("\nn\n");
    await runSetupWizard({ input, output, homeDir: home, cwd, platform: "linux", env: {}, interactive: true });
    assert.match(out, /SKIPPED: Invalid JSON at line 1, column \d+/);
    assert.ok(!out.includes("ghp_"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("long numbers and a server named __proto__ survive wrap", () => {
  const dir = tmp();
  try {
    const cfg = join(dir, "mcp.json");
    writeFileSync(cfg, `{ // c\n "n": ${"1".repeat(70)}, "mcpServers": { "s": { "command": "npx" } } }`);
    const res = applyMcpConfigTransform(cfg, "wrap", { apply: true });
    assert.equal(res.commentsPreserved, true);
    assert.ok(readFileSync(cfg, "utf8").includes("1".repeat(70)));

    const proto = join(dir, "proto.json");
    writeFileSync(proto, '{ "mcpServers": { "__proto__": { "command": "evil" }, "ok": { "command": "npx" } } }');
    const p = applyMcpConfigTransform(proto, "wrap", { apply: true });
    assert.deepEqual([...p.wrapped].sort(), ["__proto__", "ok"]);
    const servers = JSON.parse(readFileSync(proto, "utf8")).mcpServers;
    assert.ok(Object.prototype.hasOwnProperty.call(servers, "__proto__"), "server must not vanish");
    assert.equal(isWrappedServer(servers.__proto__), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
