// Regression tests: the local UI and http-proxy must not answer DNS-rebinding or cross-origin
// browser requests. Before the fix `curl -H 'Host: evil.example:8788' /api/doctor` returned 200
// with local config paths, and cross-origin POSTs were accepted.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { startUiServer, startHttpProxy } from "../src/index.mjs";

/** Raw request so Host / Origin / Sec-Fetch-Site can be set freely (fetch forbids some). */
function rawRequest(port, { method = "GET", path = "/", headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: "127.0.0.1", port, method, path, headers, setHost: !("Host" in headers) },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () =>
          resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") })
        );
      }
    );
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

async function withUi(options, fn) {
  const dir = mkdtempSync(join(tmpdir(), "mcp-guard-ui-origin-"));
  const home = join(dir, "home");
  const cwd = join(dir, "project");
  mkdirSync(home, { recursive: true });
  mkdirSync(cwd, { recursive: true });
  const handle = await startUiServer({
    host: "127.0.0.1",
    port: 0,
    homeDir: home,
    cwd,
    platform: "linux",
    env: {},
    stderr: new PassThrough(),
    ...options,
  });
  try {
    await fn(handle, { cwd });
  } finally {
    await handle.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

const POLICY_BODY = JSON.stringify({ preset: "github", tool: "github_get_issue", args: { repo: "a/b" } });

test("UI rejects a foreign Host header (DNS rebinding) on API and page routes", async () => {
  await withUi({}, async ({ port }, { cwd }) => {
    for (const path of ["/api/doctor", "/", "/app.js", "/api/audit"]) {
      const r = await rawRequest(port, { path, headers: { Host: `evil.example:${port}` } });
      assert.equal(r.status, 403, `${path} must be refused for a foreign Host`);
      assert.ok(!r.body.includes(cwd), "refusal must not leak local paths");
    }
    const post = await rawRequest(port, {
      method: "POST",
      path: "/api/policy-test",
      headers: { Host: `evil.example:${port}`, "Content-Type": "application/json" },
      body: POLICY_BODY,
    });
    assert.equal(post.status, 403);
  });
});

test("UI accepts loopback Host values with the bound port only", async () => {
  await withUi({}, async ({ port }) => {
    for (const h of [`127.0.0.1:${port}`, `localhost:${port}`, `LOCALHOST:${port}`, `[::1]:${port}`]) {
      const r = await rawRequest(port, { path: "/api/doctor", headers: { Host: h } });
      assert.equal(r.status, 200, `Host ${h} should be accepted`);
    }
    for (const h of [`127.0.0.1:${port + 1}`, "localhost", "127.0.0.1.evil.example", "localhost.evil.example"]) {
      const r = await rawRequest(port, { path: "/api/doctor", headers: { Host: h } });
      assert.equal(r.status, 403, `Host ${h} should be refused`);
    }
  });
});

test("UI rejects cross-origin API requests and accepts same-origin and non-browser ones", async () => {
  await withUi({}, async ({ port }) => {
    const host = `127.0.0.1:${port}`;
    const post = (headers) =>
      rawRequest(port, {
        method: "POST",
        path: "/api/policy-test",
        headers: { Host: host, "Content-Type": "application/json", ...headers },
        body: POLICY_BODY,
      });

    assert.equal((await post({ Origin: "https://evil.example" })).status, 403);
    assert.equal((await post({ Origin: "null" })).status, 403);
    assert.equal((await post({ Origin: `http://localhost:${port + 1}` })).status, 403, "other local port is another origin");
    assert.equal((await post({ "Sec-Fetch-Site": "cross-site" })).status, 403);
    assert.equal((await post({ Origin: `http://${host}` })).status, 200);
    assert.equal((await post({})).status, 200, "curl/non-browser clients send no Origin");

    const crossGet = await rawRequest(port, {
      path: "/api/doctor",
      headers: { Host: host, Origin: "https://evil.example" },
    });
    assert.equal(crossGet.status, 403);

    // A "simple" cross-site form POST (text/plain) must not reach the API either.
    const simple = await post({ "Content-Type": "text/plain" });
    assert.equal(simple.status, 415);
  });
});

test("UI bound to a non-loopback host accepts IP literals and --allow-host names only", async () => {
  await withUi({ host: "0.0.0.0", allowedHosts: ["mybox.local"] }, async ({ port }) => {
    assert.equal((await rawRequest(port, { path: "/api/doctor", headers: { Host: `192.168.1.5:${port}` } })).status, 200);
    assert.equal((await rawRequest(port, { path: "/api/doctor", headers: { Host: "localhost:9999" } })).status, 200);
    assert.equal((await rawRequest(port, { path: "/api/doctor", headers: { Host: `mybox.local:${port}` } })).status, 200);
    assert.equal((await rawRequest(port, { path: "/api/doctor", headers: { Host: `evil.example:${port}` } })).status, 403);
  });
});

function makeUpstream() {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url: String(url), init });
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { ok: true } }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };
  return { calls, fetchImpl };
}

async function withProxy(options, fn) {
  const upstream = makeUpstream();
  const handle = await startHttpProxy({
    upstream: "https://mcp.example.com/mcp",
    host: "127.0.0.1",
    port: 0,
    stderr: new PassThrough(),
    fetchImpl: upstream.fetchImpl,
    ...options,
  });
  try {
    await fn(handle, upstream);
  } finally {
    await handle.close();
  }
}

const RPC = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} });

test("http-proxy rejects foreign Origins with 403 before contacting upstream", async () => {
  await withProxy({}, async ({ port }, upstream) => {
    const host = `127.0.0.1:${port}`;
    const send = (headers) =>
      rawRequest(port, {
        method: "POST",
        path: "/mcp",
        headers: { Host: host, "Content-Type": "application/json", Accept: "application/json, text/event-stream", ...headers },
        body: RPC,
      });

    const evil = await send({ Origin: "https://evil.example" });
    assert.equal(evil.status, 403);
    assert.equal(JSON.parse(evil.body).error.code, -32000);
    assert.equal((await send({ Origin: "null" })).status, 403);
    assert.equal(upstream.calls.length, 0, "a refused request must never reach upstream");

    // Any other local page is a different origin too: it could send blind tools/call.
    assert.equal((await send({ Origin: "http://localhost:3000" })).status, 403);
    assert.equal((await send({ Origin: "http://localhost:6274" })).status, 403, "Inspector needs --allow-origin");
    assert.equal(upstream.calls.length, 0, "a refused request must never reach upstream");

    assert.equal((await send({})).status, 200, "non-browser MCP clients send no Origin");
    assert.equal((await send({ Origin: `http://${host}` })).status, 200, "own origin");
    assert.equal(upstream.calls.length, 2);
  });
});

test("http-proxy accepts a local browser client only via allowedOrigins", async () => {
  await withProxy({ allowedOrigins: ["http://localhost:6274"] }, async ({ port }) => {
    const send = (origin) =>
      rawRequest(port, {
        method: "POST",
        path: "/mcp",
        headers: { Host: `127.0.0.1:${port}`, "Content-Type": "application/json", Origin: origin },
        body: RPC,
      });
    assert.equal((await send("http://localhost:6274")).status, 200);
    assert.equal((await send("http://localhost:3000")).status, 403);
  });
});

test("http-proxy strips Cookie before contacting upstream unless forwardCookies", async () => {
  for (const [opts, expectCookie] of [[{}, false], [{ forwardCookies: true }, true]]) {
    await withProxy(opts, async ({ port }, upstream) => {
      const r = await rawRequest(port, {
        method: "POST",
        path: "/mcp",
        headers: { Host: `127.0.0.1:${port}`, "Content-Type": "application/json", Cookie: "session=abc" },
        body: RPC,
      });
      assert.equal(r.status, 200);
      const sent = upstream.calls[0].init.headers;
      const names = Object.keys(sent).map((k) => k.toLowerCase());
      assert.equal(names.includes("cookie"), expectCookie, JSON.stringify(opts));
    });
  }
});

test("http-proxy rejects a foreign Host header (DNS rebinding), including on health", async () => {
  await withProxy({}, async ({ port }, upstream) => {
    for (const path of ["/mcp", "/_mcp-guard/health"]) {
      const r = await rawRequest(port, { path, headers: { Host: `evil.example:${port}`, Accept: "text/event-stream" } });
      assert.equal(r.status, 403, `${path} must be refused`);
      // Exactly the static refusal: nothing else (such as the upstream URL) is in the body.
      assert.deepEqual(JSON.parse(r.body), {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32000, message: "Forbidden: Host not allowed by mcp-guard." },
      });
    }
    assert.equal(upstream.calls.length, 0);
  });
});

test("http-proxy honours allowedOrigins and allowedHosts", async () => {
  await withProxy(
    { host: "0.0.0.0", allowedOrigins: ["https://app.example.com"], allowedHosts: ["mcp-guard"] },
    async ({ port }) => {
      const send = (headers) =>
        rawRequest(port, {
          method: "POST",
          path: "/mcp",
          headers: { "Content-Type": "application/json", Accept: "application/json", ...headers },
          body: RPC,
        });
      assert.equal((await send({ Host: "mcp-guard:8787", Origin: "https://app.example.com" })).status, 200);
      assert.equal((await send({ Host: "mcp-guard:8787", Origin: "https://other.example.com" })).status, 403);
      assert.equal((await send({ Host: "evil.example:8787" })).status, 403);
    }
  );
});
