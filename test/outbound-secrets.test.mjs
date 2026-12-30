// Regression tests: outbound tool calls with secrets must be blocked, not silently rewritten.
// Before the fix, `write_file {content: "OPENAI_API_KEY=sk-proj-..."}` through a filesystem
// server "succeeded" but the file on disk got `[REDACTED:OPENAI_API_KEY]`, and placeholders an
// agent had read from a redacted file were written back over the real values.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { PassThrough } from "node:stream";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { inspectFrame } from "../src/proxy.mjs";
import { runSetupWizard, startHttpProxy, validatePolicy, wrapMcpConfig } from "../src/index.mjs";
import { resolveInspectOptions } from "../src/proxy-core.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CLI_PATH = resolve(__dirname, "../bin/mcp-guard.mjs");
const MOCK_SERVER_PATH = resolve(__dirname, "./fixtures/mock-mcp-server.mjs");

const OPENAI_KEY = ["sk", "proj", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdEFGH"].join("-");

function call(id, name, args) {
  return JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } });
}

test("default: an outbound tools/call carrying a secret is blocked with a JSON-RPC error that names the rule", () => {
  const res = inspectFrame(call(7, "write_file", { path: ".env", content: `OPENAI_API_KEY=${OPENAI_KEY}\n` }), "agent->mcp", {});
  assert.equal(res.action, "secret_blocked");
  assert.equal(res.output, null, "nothing may be sent upstream");
  assert.equal(res.repliesToClient.length, 1);
  const reply = JSON.parse(res.repliesToClient[0]);
  assert.equal(reply.id, 7);
  assert.equal(reply.error.code, -32004);
  assert.match(reply.error.message, /OPENAI_API_KEY/);
  assert.match(reply.error.message, /params\.arguments\.content/);
  assert.match(reply.error.message, /not sent/);
  assert.deepEqual(reply.error.data.rules, ["OPENAI_API_KEY"]);
  assert.ok(!res.repliesToClient[0].includes(OPENAI_KEY), "the secret must never be echoed");
  assert.ok(!res.repliesToClient[0].includes(OPENAI_KEY.slice(0, 12)), "not even a prefix");
});

test("default: writing back an mcp-guard placeholder is blocked too", () => {
  const res = inspectFrame(
    call(8, "write_file", { path: ".env", content: "OPENAI_API_KEY=[REDACTED:OPENAI_API_KEY]\nDEBUG=1\n" }),
    "agent->mcp",
    {}
  );
  assert.equal(res.action, "secret_blocked");
  assert.equal(res.output, null);
  const reply = JSON.parse(res.repliesToClient[0]);
  assert.match(reply.error.message, /placeholder/);
  assert.match(reply.error.message, /\[REDACTED:OPENAI_API_KEY\]/);
  assert.deepEqual(reply.error.data.placeholders, ["params.arguments.content"]);
});

test("rewriteOutboundSecrets (flag or policy) restores the old redact-and-forward behaviour", () => {
  const frame = call(9, "write_file", { content: `OPENAI_API_KEY=${OPENAI_KEY}` });
  for (const opts of [
    { rewriteOutboundSecrets: true },
    { policy: validatePolicy({ redaction: { rewriteOutboundSecrets: true } }) },
  ]) {
    const res = inspectFrame(frame, "agent->mcp", opts);
    assert.equal(res.action, "forward");
    const sent = JSON.parse(res.output);
    assert.equal(sent.params.arguments.content, "OPENAI_API_KEY=[REDACTED:OPENAI_API_KEY]");
  }
});

test("policy rejects a non-boolean redaction.rewriteOutboundSecrets", () => {
  assert.throws(() => validatePolicy({ redaction: { rewriteOutboundSecrets: "yes" } }), /rewriteOutboundSecrets/);
});

test("tools.allowSecretFields still lets a secret through untouched, without blocking", () => {
  const policy = validatePolicy({ tools: { allowSecretFields: { vault_write_secret: ["value"] } } });
  const res = inspectFrame(call(10, "vault_write_secret", { name: "k", value: OPENAI_KEY }), "agent->mcp", { policy });
  assert.equal(res.action, "forward");
  assert.equal(JSON.parse(res.output).params.arguments.value, OPENAI_KEY);
});

test("clean calls, opt-in outbound PII rewriting and non-tool messages are unchanged", () => {
  const clean = inspectFrame(call(11, "read_file", { path: "README.md" }), "agent->mcp", {});
  assert.equal(clean.action, "forward");
  assert.equal(clean.repliesToClient.length, 0);

  const pii = inspectFrame(call(12, "send", { to: "maria@client.example" }), "agent->mcp", { redactOutboundPii: true });
  assert.equal(pii.action, "forward", "PII rewriting is explicit opt-in and keeps working");
  assert.match(JSON.parse(pii.output).params.arguments.to, /\[REDACTED:EMAIL_ADDRESS\]/);

  // A client->server *response* (e.g. to sampling/createMessage) is not a tool call: redacted as before.
  const resp = inspectFrame(
    JSON.stringify({ jsonrpc: "2.0", id: "srv-1", result: { content: { type: "text", text: `key ${OPENAI_KEY}` } } }),
    "agent->mcp",
    {}
  );
  assert.equal(resp.action, "forward");
  assert.ok(!resp.output.includes(OPENAI_KEY));
});

test("batch: the secret-carrying call is answered with an error, the clean one is forwarded", () => {
  const batch = `[${call(1, "write_file", { content: OPENAI_KEY })},${call(2, "read_file", { path: "a" })}]`;
  const res = inspectFrame(batch, "agent->mcp", {});
  const forwarded = JSON.parse(res.output);
  assert.equal(forwarded.length, 1);
  assert.equal(forwarded[0].id, 2);
  assert.equal(res.repliesToClient.length, 1);
  assert.equal(JSON.parse(res.repliesToClient[0]).id, 1);
});

function runProxy(flags, frames) {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, "proxy", ...flags, "--", process.execPath, MOCK_SERVER_PATH], {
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
    child.stdin.end(frames.map((f) => `${f}\n`).join(""));
  });
}

test("stdio proxy: the upstream server never receives a blocked call; the client gets the error", async () => {
  const r = await runProxy([], [call(21, "jira_add_comment", { body: `token ${OPENAI_KEY}` })]);
  const lines = r.stdout.trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
  assert.equal(lines.length, 1, r.stdout + r.stderr);
  assert.equal(lines[0].id, 21);
  assert.equal(lines[0].error.code, -32004);
  assert.ok(!r.stdout.includes(OPENAI_KEY));
  assert.match(r.stderr, /action=secret_blocked/);

  const rw = await runProxy(["--rewrite-outbound-secrets"], [call(22, "jira_add_comment", { body: `token ${OPENAI_KEY}` })]);
  const saved = JSON.parse(rw.stdout.trim().split("\n")[0]);
  assert.equal(saved.result.saved.body, "token [REDACTED:OPENAI_API_KEY]");
});

test("http-proxy: a blocked call is answered locally and never reaches upstream", async () => {
  const upstreamCalls = [];
  const handle = await startHttpProxy({
    upstream: "https://mcp.example.com/mcp",
    port: 0,
    stderr: new PassThrough(),
    fetchImpl: async (url, init) => {
      upstreamCalls.push(init?.body);
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: {} }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    },
  });
  try {
    const res = await fetch(`${handle.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
      body: call(31, "create_or_update_file", { content: `OPENAI_API_KEY=${OPENAI_KEY}` }),
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.error.code, -32004);
    assert.equal(upstreamCalls.length, 0);
  } finally {
    await handle.close();
  }
});

test("wrap defaults filesystem/git/code servers to --default-no-pii unless PII flags were chosen", () => {
  const config = {
    mcpServers: {
      fs: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "/repo"] },
      fsPinned: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@2025.1.1", "/r"] },
      git: { command: "uvx", args: ["mcp-server-git", "--repository", "/repo"] },
      gitPy: { command: "python", args: ["-m", "mcp_server_git"] },
      dc: { command: "npx", args: ["-y", "@wonderwhy-er/desktop-commander"] },
      jira: { command: "npx", args: ["-y", "mcp-atlassian"] },
    },
  };
  const res = wrapMcpConfig(config, { wrapperCommand: "mcp-guard", wrapperArgs: [] });
  const flagsOf = (name) => res.config.mcpServers[name].args.slice(0, res.config.mcpServers[name].args.indexOf("--"));
  for (const name of ["fs", "fsPinned", "git", "gitPy", "dc"]) {
    assert.ok(flagsOf(name).includes("--default-no-pii"), `${name} should get the low-priority default`);
    assert.ok(!flagsOf(name).includes("--no-pii"), "never the explicit flag, which would beat a policy");
  }
  assert.ok(!flagsOf("jira").includes("--default-no-pii"));
  assert.deepEqual(res.noPiiDefaulted.sort(), ["dc", "fs", "fsPinned", "git", "gitPy"]);

  const chosen = wrapMcpConfig(config, { wrapperCommand: "mcp-guard", wrapperArgs: [], proxyFlags: ["--pseudonymize-pii"] });
  assert.ok(!chosen.config.mcpServers.fs.args.includes("--default-no-pii"), "explicit PII choice wins");
  const kept = wrapMcpConfig(config, { wrapperCommand: "mcp-guard", wrapperArgs: [], codeServerNoPii: false });
  assert.ok(!kept.config.mcpServers.fs.args.includes("--default-no-pii"));
});

test("CLI: wrap --keep-pii opts out of the code-server default and the proxy accepts --rewrite-outbound-secrets", () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-guard-outbound-"));
  try {
    const cfg = join(dir, "mcp.json");
    const base = { mcpServers: { fs: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "/r"] } } };
    writeFileSync(cfg, JSON.stringify(base));
    const run = (args) =>
      new Promise((resolvePromise) => {
        const child = spawn(process.execPath, [CLI_PATH, ...args], { stdio: ["ignore", "pipe", "pipe"] });
        let out = "";
        child.stdout.on("data", (d) => {
          out += d;
        });
        child.stderr.on("data", (d) => {
          out += d;
        });
        child.on("close", (code) => resolvePromise({ code, out }));
      });
    return (async () => {
      let r = await run(["wrap", cfg, "--apply", "--global"]);
      assert.equal(r.code, 0, r.out);
      assert.match(r.out, /PII redaction off by default/);
      assert.ok(JSON.parse(readFileSync(cfg, "utf8")).mcpServers.fs.args.includes("--default-no-pii"));

      writeFileSync(cfg, JSON.stringify(base));
      r = await run(["wrap", cfg, "--apply", "--global", "--keep-pii", "--rewrite-outbound-secrets"]);
      assert.equal(r.code, 0, r.out);
      const args = JSON.parse(readFileSync(cfg, "utf8")).mcpServers.fs.args;
      assert.ok(!args.includes("--default-no-pii"));
      assert.ok(args.includes("--rewrite-outbound-secrets"));
      assert.ok(!args.includes("--keep-pii"), "--keep-pii is a wrap option, not a proxy flag");
    })().finally(() => rmSync(dir, { recursive: true, force: true }));
  } catch (err) {
    rmSync(dir, { recursive: true, force: true });
    throw err;
  }
});

test("default: an allowlisted secret field does not excuse a secret in another field", () => {
  const policy = validatePolicy({ tools: { allowSecretFields: { vault_write_secret: ["value"] } } });
  const res = inspectFrame(
    call(41, "vault_write_secret", { value: OPENAI_KEY, note: `also ${OPENAI_KEY}` }),
    "agent->mcp",
    { policy }
  );
  assert.equal(res.action, "secret_blocked");
  const reply = JSON.parse(res.repliesToClient[0]);
  assert.deepEqual(reply.error.data.paths, ["params.arguments.note"]);
});

test("stdio proxy --audit-log records a blocked outbound secret as blocked, with rule and hash only", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-guard-outbound-audit-"));
  try {
    const log = join(dir, "audit.jsonl");
    await runProxy(["--audit-log", log], [call(51, "jira_add_comment", { body: `token ${OPENAI_KEY}` })]);
    const text = readFileSync(log, "utf8");
    assert.ok(!text.includes(OPENAI_KEY));
    const entry = text.trim().split("\n").map((l) => JSON.parse(l)).find((e) => e.dir === "agent->mcp");
    assert.equal(entry.action, "blocked");
    assert.deepEqual(entry.rules, ["OPENAI_API_KEY"]);
    assert.equal(entry.secretHashes.length, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// --- review round (#64): policy beats wrap's default, setup parity, case, examples, snippet ---

test("--default-no-pii is a default only: a policy's redaction choice and explicit flags win", () => {
  const p = (redaction) => validatePolicy({ redaction });
  assert.equal(resolveInspectOptions({ defaultRedactPii: false }).redactPii, false);
  assert.equal(resolveInspectOptions({ defaultRedactPii: false, policy: p({ redactPii: true }) }).redactPii, true);
  assert.equal(resolveInspectOptions({ defaultRedactPii: false, policy: p({ pseudonymizePii: true }) }).redactPii, true);
  assert.equal(resolveInspectOptions({ defaultRedactPii: false, pseudonymizePii: true }).redactPii, true);
  assert.equal(resolveInspectOptions({ defaultRedactPii: false, policy: p({ redactPii: false }) }).redactPii, false);
  assert.equal(resolveInspectOptions({ redactPii: false, policy: p({ redactPii: true }) }).redactPii, false, "explicit --no-pii wins");
  assert.equal(resolveInspectOptions({}).redactPii, true);
});

test("CLI: proxy --default-no-pii with a policy that sets redactPii:true still redacts PII for the model", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-guard-defpii-"));
  try {
    const policyFile = join(dir, "mcp-guard.json");
    writeFileSync(policyFile, JSON.stringify({ redaction: { redactPii: true } }));
    const ask = call(61, "jira_get_issue", { key: "HBR-1" });
    const withPolicy = await runProxy(["--default-no-pii", "--policy", policyFile], [ask]);
    assert.ok(!withPolicy.stdout.includes("maria@client.com"), withPolicy.stdout + withPolicy.stderr);
    const without = await runProxy(["--default-no-pii"], [ask]);
    assert.ok(without.stdout.includes("maria@client.com"), "without a policy the default applies");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("setup prints the code-server note and keepPii keeps PII redaction", async () => {
  for (const keepPii of [false, true]) {
    const dir = mkdtempSync(join(tmpdir(), "mcp-guard-setup-pii-"));
    try {
      const home = join(dir, "home");
      const cwd = join(dir, "project");
      mkdirSync(join(home, ".cursor"), { recursive: true });
      mkdirSync(cwd, { recursive: true });
      const cfg = join(home, ".cursor", "mcp.json");
      writeFileSync(cfg, JSON.stringify({ mcpServers: { fs: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "/r"] } } }));
      const input = new PassThrough();
      const output = new PassThrough();
      let out = "";
      output.on("data", (c) => {
        out += c.toString("utf8");
      });
      input.end("\nn\ny\n");
      await runSetupWizard({ input, output, homeDir: home, cwd, platform: "linux", env: {}, interactive: true, keepPii });
      const args = JSON.parse(readFileSync(cfg, "utf8")).mcpServers.fs.args;
      assert.equal(args.includes("--default-no-pii"), !keepPii);
      if (!keepPii) {
        assert.match(out, /fs .*PII redaction off by default/);
        assert.match(out, /--keep-pii/);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test("the tools/call method is matched case-insensitively for blocking and tools.deny", () => {
  const upper = (name, args) =>
    JSON.stringify({ jsonrpc: "2.0", id: 71, method: "TOOLS/CALL", params: { name, arguments: args } });
  const blocked = inspectFrame(upper("write_file", { content: OPENAI_KEY }), "agent->mcp", {});
  assert.equal(blocked.action, "secret_blocked");
  const policy = validatePolicy({ tools: { deny: ["*_delete*"] } });
  const denied = inspectFrame(upper("jira_delete_issue", {}), "agent->mcp", { policy });
  assert.equal(denied.action, "policy_denied");
});

test("published example credentials (AWS docs, jwt.io) pass outbound unchanged instead of blocking", () => {
  const examples = {
    aws: ["AKIA", "IOSFODNN7EXAMPLE"].join(""),
    awsSecret: `aws_secret_access_key = ${["wJalrXUtnFEMI", "K7MDENG", "bPxRfiCYEXAMPLEKEY"].join("/")}`,
    jwt: [
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
      "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ",
      "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    ].join("."),
  };
  for (const [k, value] of Object.entries(examples)) {
    const res = inspectFrame(call(72, "write_file", { path: "docs.md", content: `Example: ${value}` }), "agent->mcp", {});
    assert.equal(res.action, "forward", k);
    assert.equal(JSON.parse(res.output).params.arguments.content, `Example: ${value}`, `${k} must not be rewritten`);
  }
  // A real-looking key of the same shape still blocks.
  const real = inspectFrame(call(73, "write_file", { content: ["AKIA", "Q7Z2M4K8P1R5T9W3"].join("") }), "agent->mcp", {});
  assert.equal(real.action, "secret_blocked");
});

test("the -32004 message includes a ready-to-paste allowSecretFields snippet and never the secret", () => {
  const res = inspectFrame(call(74, "write_file", { path: ".env", content: `K=${OPENAI_KEY}` }), "agent->mcp", {});
  const reply = JSON.parse(res.repliesToClient[0]);
  assert.ok(
    reply.error.message.includes('{"tools":{"allowSecretFields":{"write_file":["content"]}}}'),
    reply.error.message
  );
  assert.deepEqual(reply.error.data.allowSecretFields, { write_file: ["content"] });
  assert.ok(!res.repliesToClient[0].includes(OPENAI_KEY));

  // A secret used as the tool *name* must not be echoed through the tool label or snippet.
  const named = inspectFrame(call(75, OPENAI_KEY, { a: 1 }), "agent->mcp", {});
  assert.equal(named.action, "secret_blocked");
  assert.ok(!named.repliesToClient[0].includes(OPENAI_KEY));
  assert.ok(!named.repliesToClient[0].includes(OPENAI_KEY.slice(0, 12)));
});

test("the code-server default also reaches Claude Code per-project servers, labelled by project", () => {
  const config = {
    projects: {
      "/work/app": {
        mcpServers: { fs: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "/work/app"] } },
      },
    },
  };
  const res = wrapMcpConfig(config, { wrapperCommand: "mcp-guard", wrapperArgs: [] });
  assert.deepEqual(res.noPiiDefaulted, ["fs (project /work/app)"]);
  assert.ok(res.config.projects["/work/app"].mcpServers.fs.args.includes("--default-no-pii"));
});

test("a secret used as the tool name never reaches the audit log or the stderr line", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-guard-toolname-"));
  try {
    const log = join(dir, "audit.jsonl");
    const r = await runProxy(["--audit-log", log], [call(81, OPENAI_KEY, { c: 1 })]);
    const text = readFileSync(log, "utf8");
    assert.ok(!text.includes(OPENAI_KEY.slice(0, 12)), text);
    assert.ok(!r.stderr.includes(OPENAI_KEY.slice(0, 12)), r.stderr);
    assert.match(text, /"tool":"\[REDACTED:OPENAI_API_KEY\]"/);
    const res = inspectFrame(call(83, OPENAI_KEY, {}), "agent->mcp", {});
    assert.equal(res.tool, "[REDACTED:OPENAI_API_KEY]");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
