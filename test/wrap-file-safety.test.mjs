// Regression tests: `wrap` / `unwrap --apply` must keep a config's permissions, owner and
// symlinks. Before the fix the temp-file-and-rename write made a `chmod 600` config 0644
// (world-readable, often with API keys in `env`) and replaced a symlinked config with a
// regular file, leaving the real file (e.g. in a dotfiles repo) unwrapped.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  chownSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { applyMcpConfigTransform, isWrappedServer } from "../src/index.mjs";

const CLI_PATH = resolve(dirname(fileURLToPath(import.meta.url)), "../bin/mcp-guard.mjs");
const POSIX = process.platform !== "win32";
const IS_ROOT = POSIX && typeof process.getuid === "function" && process.getuid() === 0;
const CONFIG = `${JSON.stringify({ mcpServers: { fs: { command: "npx", args: ["-y", "some-server"] } } }, null, 2)}\n`;

function mode(p) {
  return statSync(p).mode & 0o777;
}

function tmp() {
  return mkdtempSync(join(tmpdir(), "mcp-guard-wrap-safety-"));
}

test("wrap --apply keeps a 0600 config at 0600, and its .bak too", { skip: !POSIX }, () => {
  const dir = tmp();
  try {
    const cfg = join(dir, "mcp.json");
    writeFileSync(cfg, CONFIG);
    chmodSync(cfg, 0o600);
    const res = applyMcpConfigTransform(cfg, "wrap", { apply: true });
    assert.equal(res.applied, true);
    assert.equal(mode(cfg).toString(8), "600");
    assert.equal(mode(res.backupPath).toString(8), "600");
    assert.equal(isWrappedServer(JSON.parse(readFileSync(cfg, "utf8")).mcpServers.fs), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("unwrap --apply keeps a 0640 config at 0640", { skip: !POSIX }, () => {
  const dir = tmp();
  try {
    const cfg = join(dir, "mcp.json");
    writeFileSync(cfg, CONFIG);
    applyMcpConfigTransform(cfg, "wrap", { apply: true });
    chmodSync(cfg, 0o640);
    const res = applyMcpConfigTransform(cfg, "unwrap", { apply: true });
    assert.equal(res.applied, true);
    assert.equal(mode(cfg).toString(8), "640");
    assert.equal(mode(res.backupPath).toString(8), "640");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("wrap --apply through a symlink writes the target and keeps the link", { skip: !POSIX }, () => {
  const dir = tmp();
  try {
    const dotfiles = join(dir, "dotfiles");
    const client = join(dir, "client");
    mkdirSync(dotfiles);
    mkdirSync(client);
    const real = join(dotfiles, "mcp.json");
    const link = join(client, "mcp.json");
    writeFileSync(real, CONFIG);
    chmodSync(real, 0o600);
    symlinkSync(real, link);

    const res = applyMcpConfigTransform(link, "wrap", { apply: true });
    assert.equal(res.applied, true);
    assert.equal(lstatSync(link).isSymbolicLink(), true, "symlink must stay a symlink");
    assert.equal(isWrappedServer(JSON.parse(readFileSync(real, "utf8")).mcpServers.fs), true);
    assert.equal(mode(real).toString(8), "600");
    assert.equal(mode(res.backupPath).toString(8), "600");
    assert.equal(readFileSync(res.backupPath, "utf8"), CONFIG);
    // No stray temp files on either side of the link.
    for (const d of [dotfiles, client]) {
      assert.deepEqual(
        readdirSync(d).filter((n) => n.includes(".tmp-")),
        [],
        `temp file left in ${d}`
      );
    }

    const back = applyMcpConfigTransform(link, "unwrap", { apply: true });
    assert.equal(back.applied, true);
    assert.equal(lstatSync(link).isSymbolicLink(), true);
    assert.equal(isWrappedServer(JSON.parse(readFileSync(real, "utf8")).mcpServers.fs), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("wrap --apply keeps the file owner when run as root", { skip: !IS_ROOT }, () => {
  const dir = tmp();
  try {
    const cfg = join(dir, "mcp.json");
    writeFileSync(cfg, CONFIG);
    chownSync(cfg, 12345, 12346);
    const res = applyMcpConfigTransform(cfg, "wrap", { apply: true });
    assert.equal(statSync(cfg).uid, 12345);
    assert.equal(statSync(cfg).gid, 12346);
    assert.equal(statSync(res.backupPath).uid, 12345);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI: chmod 600 mcp.json; mcp-guard wrap mcp.json --apply keeps 600", { skip: !POSIX }, () => {
  const dir = tmp();
  try {
    const cfg = join(dir, "mcp.json");
    writeFileSync(cfg, CONFIG);
    chmodSync(cfg, 0o600);
    const r = spawnSync(process.execPath, [CLI_PATH, "wrap", cfg, "--apply"], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(mode(cfg).toString(8), "600");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
