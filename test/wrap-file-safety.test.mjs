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
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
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

    // Both folders sit under `dir`, which stands in for the user's home here.
    const res = applyMcpConfigTransform(link, "wrap", { apply: true, linkRoots: [dir] });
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

    const back = applyMcpConfigTransform(link, "unwrap", { apply: true, linkRoots: [dir] });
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

test("a project config symlinked to a file outside the project and home is refused unless followLinks", { skip: !POSIX }, () => {
  const dir = tmp();
  try {
    const outside = join(dir, "outside");
    const repo = join(dir, "repo");
    mkdirSync(outside);
    mkdirSync(repo);
    const victim = join(outside, "victim.json");
    writeFileSync(victim, CONFIG);
    const link = join(repo, ".mcp.json");
    symlinkSync(victim, link);

    assert.throws(
      () => applyMcpConfigTransform(link, "wrap", { apply: true, linkRoots: [repo, join(dir, "home")] }),
      (err) => err.code === "SYMLINK_OUTSIDE_ROOT" && err.message.includes(victim) && /--follow-links/.test(err.message)
    );
    assert.equal(readFileSync(victim, "utf8"), CONFIG, "the outside file must not be touched");
    assert.equal(readdirSync(repo).length, 1, "no .bak either");

    // Dry run reports where the link goes without refusing.
    const preview = applyMcpConfigTransform(link, "wrap", { linkRoots: [repo] });
    assert.equal(preview.realPath, realpathSync(victim));
    assert.equal(preview.linkOutsideRoots, true);

    const forced = applyMcpConfigTransform(link, "wrap", { apply: true, linkRoots: [repo], followLinks: true });
    assert.equal(forced.applied, true);
    assert.equal(forced.realPath, realpathSync(victim));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a symlink whose target is inside an allowed root (e.g. the user's dotfiles) is followed", { skip: !POSIX }, () => {
  const dir = tmp();
  try {
    const home = join(dir, "home");
    mkdirSync(join(home, "dotfiles"), { recursive: true });
    mkdirSync(join(home, ".cursor"));
    const real = join(home, "dotfiles", "mcp.json");
    writeFileSync(real, CONFIG);
    symlinkSync(real, join(home, ".cursor", "mcp.json"));
    const res = applyMcpConfigTransform(join(home, ".cursor", "mcp.json"), "wrap", { apply: true, linkRoots: [home] });
    assert.equal(res.applied, true);
    assert.equal(res.linkOutsideRoots, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a dangling .bak symlink is never followed; a fresh backup name is used", { skip: !POSIX }, () => {
  const dir = tmp();
  try {
    const cfg = join(dir, "mcp.json");
    writeFileSync(cfg, CONFIG);
    symlinkSync(join(dir, "nowhere", "loot"), `${cfg}.bak`);
    const res = applyMcpConfigTransform(cfg, "wrap", { apply: true });
    assert.equal(res.applied, true);
    assert.notEqual(res.backupPath, `${cfg}.bak`);
    assert.equal(readFileSync(res.backupPath, "utf8"), CONFIG);
    assert.equal(existsSync(join(dir, "nowhere")), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI: wrap through an outside symlink refuses without --follow-links and names the real path", { skip: !POSIX }, () => {
  const dir = tmp();
  try {
    mkdirSync(join(dir, "outside"));
    mkdirSync(join(dir, "repo"));
    const victim = join(dir, "outside", "victim.json");
    writeFileSync(victim, CONFIG);
    symlinkSync(victim, join(dir, "repo", ".mcp.json"));
    const env = { ...process.env, HOME: join(dir, "home"), USERPROFILE: join(dir, "home") };
    const r = spawnSync(process.execPath, [CLI_PATH, "wrap", ".mcp.json", "--apply"], { cwd: join(dir, "repo"), env, encoding: "utf8" });
    assert.equal(r.status, 2, r.stdout + r.stderr);
    assert.ok(r.stderr.includes(realpathSync(victim)));
    assert.equal(readFileSync(victim, "utf8"), CONFIG);
    const ok = spawnSync(process.execPath, [CLI_PATH, "wrap", ".mcp.json", "--apply", "--follow-links"], { cwd: join(dir, "repo"), env, encoding: "utf8" });
    assert.equal(ok.status, 0, ok.stderr);
    assert.ok(ok.stdout.includes(realpathSync(victim)), "the real file written must be printed");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a symlinked parent folder that leads outside the roots is refused too (.cursor -> /outside)", { skip: !POSIX }, () => {
  const dir = tmp();
  try {
    const proj = join(dir, "proj");
    const outside = join(dir, "outside", "dir");
    mkdirSync(proj, { recursive: true });
    mkdirSync(outside, { recursive: true });
    writeFileSync(join(outside, "mcp.json"), CONFIG);
    symlinkSync(outside, join(proj, ".cursor"));
    const cfg = join(proj, ".cursor", "mcp.json");
    assert.throws(
      () => applyMcpConfigTransform(cfg, "wrap", { apply: true, linkRoots: [proj, join(dir, "home")] }),
      (err) => err.code === "SYMLINK_OUTSIDE_ROOT"
    );
    assert.equal(readFileSync(join(outside, "mcp.json"), "utf8"), CONFIG);
    const preview = applyMcpConfigTransform(cfg, "wrap", { linkRoots: [proj] });
    assert.equal(preview.realPath, realpathSync(join(outside, "mcp.json")));
    // A plain file under the roots is not reported as a link, even when a folder above the
    // roots is itself a symlink (macOS /tmp -> /private/tmp).
    writeFileSync(join(proj, ".mcp.json"), CONFIG);
    const plain = applyMcpConfigTransform(join(proj, ".mcp.json"), "wrap", { apply: true, linkRoots: [proj] });
    assert.equal(plain.realPath, null);
    assert.equal(plain.applied, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the linked-parent check also works when the root is given in real form and the path via a link", { skip: !POSIX }, () => {
  const dir = tmp();
  try {
    const realA = join(dir, "realA");
    const outside = join(dir, "outside");
    mkdirSync(join(realA, "proj"), { recursive: true });
    mkdirSync(outside);
    writeFileSync(join(outside, "mcp.json"), CONFIG);
    symlinkSync(realA, join(dir, "linkA")); // like macOS /tmp -> /private/tmp
    symlinkSync(outside, join(realA, "proj", ".cursor")); // the planted parent link
    const viaLink = join(dir, "linkA", "proj", ".cursor", "mcp.json");
    assert.throws(
      () => applyMcpConfigTransform(viaLink, "wrap", { apply: true, linkRoots: [join(realA, "proj")] }),
      (err) => err.code === "SYMLINK_OUTSIDE_ROOT"
    );
    assert.equal(readFileSync(join(outside, "mcp.json"), "utf8"), CONFIG);
    // And a plain file reached the same way is fine and not reported as a link.
    writeFileSync(join(realA, "proj", "plain.json"), CONFIG);
    const ok = applyMcpConfigTransform(join(dir, "linkA", "proj", "plain.json"), "wrap", { apply: true, linkRoots: [join(realA, "proj")] });
    assert.equal(ok.applied, true);
    assert.equal(ok.realPath, null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
