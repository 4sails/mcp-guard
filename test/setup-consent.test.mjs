// Regression tests: `mcp-guard setup` must never change MCP configs without explicit consent.
// Before the fix, `setup </dev/null` and `printf '\nn\n' | setup` both wrote the configs,
// because the prompter returned "" at EOF and the [Y/n] prompt treated "" as yes.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { PassThrough } from "node:stream";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { runSetupWizard, isWrappedServer } from "../src/index.mjs";

const CLI_PATH = resolve(dirname(fileURLToPath(import.meta.url)), "../bin/mcp-guard.mjs");
const ORIGINAL = `${JSON.stringify({ mcpServers: { fs: { command: "npx", args: ["-y", "some-server"] } } }, null, 2)}\n`;

function makeFixture() {
  const dir = mkdtempSync(join(tmpdir(), "mcp-guard-setup-consent-"));
  const home = join(dir, "home");
  const cwd = join(dir, "project");
  mkdirSync(join(home, ".cursor"), { recursive: true });
  mkdirSync(cwd, { recursive: true });
  const cfgPath = join(home, ".cursor", "mcp.json");
  writeFileSync(cfgPath, ORIGINAL, "utf8");
  return { dir, home, cwd, cfgPath };
}

function capture() {
  const output = new PassThrough();
  const state = { text: "" };
  output.on("data", (chunk) => {
    state.text += chunk.toString("utf8");
  });
  return { output, state };
}

async function runWizard(fx, inputText, extra = {}) {
  const input = new PassThrough();
  const { output, state } = capture();
  input.end(inputText);
  const res = await runSetupWizard({
    input,
    output,
    homeDir: fx.home,
    cwd: fx.cwd,
    platform: "linux",
    env: {},
    ...extra,
  });
  return { res, out: state.text };
}

test("setup refuses to run without a TTY unless assumeYes is set, and writes nothing", async () => {
  const fx = makeFixture();
  try {
    await assert.rejects(() => runWizard(fx, ""), (err) => {
      assert.equal(err.code, "SETUP_NOT_INTERACTIVE");
      assert.match(err.message, /--yes/);
      return true;
    });
    assert.equal(readFileSync(fx.cfgPath, "utf8"), ORIGINAL);
    assert.equal(existsSync(`${fx.cfgPath}.bak`), false);
    assert.equal(existsSync(join(fx.cwd, "mcp-guard.json")), false);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("setup treats EOF at the [Y/n] apply prompt as No (printf '\\nn\\n' | setup)", async () => {
  const fx = makeFixture();
  try {
    // domain = "", create policy = n, then input ends before the apply prompt.
    const { res, out } = await runWizard(fx, "\nn\n", { interactive: true });
    assert.equal(res.applied, false);
    assert.equal(res.wrappedFiles.length, 0);
    assert.equal(readFileSync(fx.cfgPath, "utf8"), ORIGINAL);
    assert.equal(existsSync(`${fx.cfgPath}.bak`), false);
    assert.ok(!out.includes("All set"), `closing message must not claim success:\n${out}`);
    assert.match(out, /No changes were made/);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("setup treats immediate EOF as No at every prompt", async () => {
  const fx = makeFixture();
  try {
    const { res, out } = await runWizard(fx, "", { interactive: true });
    assert.equal(res.applied, false);
    assert.equal(res.createdPolicyPath, null);
    assert.equal(readFileSync(fx.cfgPath, "utf8"), ORIGINAL);
    assert.ok(!out.includes("All set"));
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("setup answering n at the apply prompt changes nothing and says so", async () => {
  const fx = makeFixture();
  try {
    const { res, out } = await runWizard(fx, "\nn\nn\n", { interactive: true });
    assert.equal(res.applied, false);
    assert.equal(readFileSync(fx.cfgPath, "utf8"), ORIGINAL);
    assert.ok(!out.includes("All set"));
    assert.ok(!out.includes("Restart your MCP client"));
    assert.match(out, /No changes were made/);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("setup with assumeYes applies safe defaults without prompting (no policy file created)", async () => {
  const fx = makeFixture();
  try {
    const { res, out } = await runWizard(fx, "", { assumeYes: true });
    assert.equal(res.applied, true);
    assert.equal(res.createdPolicyPath, null);
    assert.equal(existsSync(join(fx.cwd, "mcp-guard.json")), false);
    const cfg = JSON.parse(readFileSync(fx.cfgPath, "utf8"));
    assert.equal(isWrappedServer(cfg.mcpServers.fs), true);
    assert.ok(!out.includes("[Y/n]"), "assumeYes must not prompt");
    assert.match(out, /All set/);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

function runCli(args, { cwd, home, stdinText = "" }) {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      cwd,
      env: { ...process.env, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: join(home, ".config") },
      stdio: ["pipe", "pipe", "pipe"],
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
    child.stdin.end(stdinText);
  });
}

test("CLI: `mcp-guard setup </dev/null` exits 2 and leaves configs untouched", async () => {
  const fx = makeFixture();
  try {
    const r = await runCli(["setup"], { cwd: fx.cwd, home: fx.home });
    assert.equal(r.code, 2, r.stdout + r.stderr);
    assert.match(r.stderr, /--yes/);
    assert.ok(!r.stdout.includes("All set"));
    assert.equal(readFileSync(fx.cfgPath, "utf8"), ORIGINAL);
    assert.equal(existsSync(`${fx.cfgPath}.bak`), false);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("CLI: `printf '\\nn\\n' | mcp-guard setup` exits 2 and leaves configs untouched", async () => {
  const fx = makeFixture();
  try {
    const r = await runCli(["setup"], { cwd: fx.cwd, home: fx.home, stdinText: "\nn\n" });
    assert.equal(r.code, 2);
    assert.equal(readFileSync(fx.cfgPath, "utf8"), ORIGINAL);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("CLI: `mcp-guard setup --yes` applies without a TTY", async () => {
  const fx = makeFixture();
  try {
    const r = await runCli(["setup", "--yes", "--global"], { cwd: fx.cwd, home: fx.home });
    assert.equal(r.code, 0, r.stdout + r.stderr);
    const cfg = JSON.parse(readFileSync(fx.cfgPath, "utf8"));
    assert.equal(isWrappedServer(cfg.mcpServers.fs), true);
    assert.equal(existsSync(`${fx.cfgPath}.bak`), true);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("setup says why nothing changed when every file that needed wrapping failed", { skip: process.platform === "win32" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-guard-setup-allfail-"));
  try {
    const home = join(dir, "home");
    const cwd = join(dir, "project");
    const outside = join(dir, "outside");
    mkdirSync(home, { recursive: true });
    mkdirSync(cwd, { recursive: true });
    mkdirSync(outside, { recursive: true });
    writeFileSync(join(outside, "victim.json"), ORIGINAL);
    // A project config linked outside the project and home is refused on apply (#61).
    symlinkSync(join(outside, "victim.json"), join(cwd, ".mcp.json"));
    const { res, out } = await runWizard({ dir, home, cwd, cfgPath: join(cwd, ".mcp.json") }, "\nn\ny\n", { interactive: true });
    assert.equal(res.applied, false);
    assert.equal(res.failedFiles.length, 1);
    assert.ok(!out.includes("nothing needed wrapping"), out);
    assert.match(out, /every file that needed wrapping failed/);
    assert.equal(readFileSync(join(outside, "victim.json"), "utf8"), ORIGINAL);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
