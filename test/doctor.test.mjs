import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  discoverMcpConfigs,
  runDoctor,
  formatDoctorReport,
  isWrappedServer,
} from "../src/index.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CLI_PATH = resolve(__dirname, "../bin/mcp-guard.mjs");

function runCli(args, options = {}) {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      cwd: options.cwd || process.cwd(),
      env: options.env || process.env,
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

test("discoverMcpConfigs detects macOS, Linux, and Windows client paths and deduplicates", () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-guard-discover-"));
  const home = join(dir, "home");
  const cwd = join(dir, "project");
  mkdirSync(join(home, ".cursor"), { recursive: true });
  mkdirSync(join(cwd, ".vscode"), { recursive: true });
  mkdirSync(join(home, "Library", "Application Support", "Claude"), { recursive: true });
  mkdirSync(join(home, "AppData", "Roaming", "Claude"), { recursive: true });
  mkdirSync(join(home, ".config", "Claude"), { recursive: true });

  writeFileSync(join(home, ".cursor", "mcp.json"), '{"mcpServers":{}}\n', "utf8");
  writeFileSync(join(cwd, ".vscode", "mcp.json"), '{"servers":{}}\n', "utf8");
  writeFileSync(
    join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
    '{"mcpServers":{}}\n',
    "utf8"
  );
  writeFileSync(
    join(home, "AppData", "Roaming", "Claude", "claude_desktop_config.json"),
    '{"mcpServers":{}}\n',
    "utf8"
  );
  writeFileSync(
    join(home, ".config", "Claude", "claude_desktop_config.json"),
    '{"mcpServers":{}}\n',
    "utf8"
  );

  try {
    const mac = discoverMcpConfigs({ homeDir: home, cwd, platform: "darwin", onlyExisting: true });
    assert.ok(mac.some((c) => c.client === "Cursor" && c.scope === "global"));
    assert.ok(mac.some((c) => c.client === "VS Code" && c.scope === "project"));
    assert.ok(mac.some((c) => c.client === "Claude Desktop" && c.path.includes("Application Support")));

    const win = discoverMcpConfigs({
      homeDir: home,
      cwd,
      platform: "win32",
      env: { APPDATA: join(home, "AppData", "Roaming") },
      onlyExisting: true,
    });
    assert.ok(win.some((c) => c.client === "Claude Desktop" && c.path.includes("Roaming")));

    const linux = discoverMcpConfigs({
      homeDir: home,
      cwd,
      platform: "linux",
      env: { XDG_CONFIG_HOME: join(home, ".config") },
      onlyExisting: true,
    });
    assert.ok(linux.some((c) => c.client === "Claude Desktop" && c.path.includes(".config")));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("runDoctor reports unguarded servers, plaintext env keys (without leaking values), and policy status", () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-guard-doctor-"));
  const home = join(dir, "home");
  const cwd = join(dir, "project");
  mkdirSync(join(cwd, ".cursor"), { recursive: true });
  mkdirSync(home, { recursive: true });

  const syntheticSecret = ["ghp", "DoctorHideValue12345678901234567890"].join("_");
  writeFileSync(
    join(cwd, ".cursor", "mcp.json"),
    JSON.stringify(
      {
        mcpServers: {
          github: {
            command: "npx",
            args: ["-y", "@modelcontextprotocol/server-github"],
            env: { GITHUB_TOKEN: syntheticSecret, SAFE_VAR: "${MY_ENV}" },
          },
          alreadyProtected: {
            command: "npx",
            args: ["-y", "@4sails/mcp-guard", "proxy", "--", "npx", "-y", "jira-mcp"],
          },
          remoteLinear: {
            url: "https://mcp.linear.app/sse",
          },
        },
      },
      null,
      2
    ),
    "utf8"
  );

  try {
    const report = runDoctor({ homeDir: home, cwd, platform: "darwin", env: {} });
    assert.equal(report.ok, true);
    assert.equal(report.summary.configsFound, 1);
    assert.equal(report.summary.totalWrapped, 1);
    assert.equal(report.summary.totalUnwrapped, 1);
    assert.equal(report.summary.totalRemote, 1);
    assert.equal(report.summary.totalPlaintextEnv, 1);
    assert.deepEqual(report.configs[0].plaintextEnvVars, ["github.GITHUB_TOKEN"]);

    const formatted = formatDoctorReport(report);
    assert.ok(formatted.includes("mcp-guard doctor"));
    assert.ok(formatted.includes("github.GITHUB_TOKEN"));
    assert.ok(!formatted.includes(syntheticSecret), "Doctor output must never echo raw env values");
    assert.ok(formatted.includes("wrap --auto --dry-run"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI doctor, wrap --auto, unwrap --auto, subcommand --help, and command typo suggestions work end-to-end", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-guard-cli-onboard-"));
  const home = join(dir, "home");
  const cwd = join(dir, "project");
  mkdirSync(home, { recursive: true });
  mkdirSync(join(cwd, ".cursor"), { recursive: true });

  const cfgPath = join(cwd, ".cursor", "mcp.json");
  const initial = {
    mcpServers: {
      github: { command: "npx", args: ["-y", "@modelcontextprotocol/server-github"] },
    },
  };
  writeFileSync(cfgPath, `${JSON.stringify(initial, null, 2)}\n`, "utf8");

  const isolatedEnv = { ...process.env, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: join(home, ".config") };

  try {
    // 1. mcp-guard doctor --json
    const docRes = await runCli(["doctor", "--json"], { cwd, env: isolatedEnv });
    assert.equal(docRes.code, 0);
    const docJson = JSON.parse(docRes.stdout);
    assert.equal(docJson.ok, true);
    assert.equal(docJson.summary.totalUnwrapped, 1);

    // 2. mcp-guard wrap --auto --dry-run (does not mutate)
    const dryRes = await runCli(["wrap", "--auto", "--dry-run"], { cwd, env: isolatedEnv });
    assert.equal(dryRes.code, 0);
    assert.match(dryRes.stdout, /Dry run only/);
    assert.deepEqual(JSON.parse(readFileSync(cfgPath, "utf8")), initial);

    // 3. mcp-guard wrap --auto --apply
    const applyRes = await runCli(["wrap", "--auto", "--apply"], { cwd, env: isolatedEnv });
    assert.equal(applyRes.code, 0);
    const wrappedCfg = JSON.parse(readFileSync(cfgPath, "utf8"));
    assert.equal(isWrappedServer(wrappedCfg.mcpServers.github), true);

    // 4. mcp-guard unwrap --auto --apply restores exact original
    const unwrapRes = await runCli(["unwrap", "--auto", "--apply"], { cwd, env: isolatedEnv });
    assert.equal(unwrapRes.code, 0);
    assert.deepEqual(JSON.parse(readFileSync(cfgPath, "utf8")), initial);

    // 5. Subcommand --help exits 0
    const subHelp = await runCli(["doctor", "--help"], { cwd, env: isolatedEnv });
    assert.equal(subHelp.code, 0);
    assert.match(subHelp.stdout, /Quick Start/);

    // 6. Typo suggestion on unknown command
    const typo = await runCli(["doctr"], { cwd, env: isolatedEnv });
    assert.equal(typo.code, 2);
    assert.match(typo.stderr, /Did you mean "doctor"/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
