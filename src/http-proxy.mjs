/**
 * Zero-dependency Streamable HTTP / SSE MCP transport proxy built with `node:http` and `fetch`.
 * Reuses the exact same bidirectional policy (`mcp-guard.json`), secret/PII redaction,
 * taint/block prompt-injection tripwire, and structured JSONL audit core as `src/proxy.mjs`.
 *
 * Every request is checked for an allowed `Host` (DNS-rebinding defence) and, when present, an
 * allowed `Origin` (its own or `--allow-origin`), as the MCP Streamable HTTP transport requires
 * (`origin-guard.mjs`). Refused requests get 403 and never reach the upstream. `Cookie` is not
 * forwarded unless `forwardCookies` is set.
 */
import http from "node:http";
import { createRequestGuard, formatHostForUrl } from "./origin-guard.mjs";
import { performance } from "node:perf_hooks";
import { StringDecoder } from "node:string_decoder";
import { inspectFrame, isPreExecutionBlock, DEFAULT_MAX_FRAME_BYTES } from "./proxy.mjs";
import { createPiiPseudonymizer } from "./pseudonymize.mjs";
import {
  resolveInspectOptions,
  createSessionStore,
  openSafeAuditLogger,
  createAuditRecorder,
  sanitizeLogToken,
  buildToolGuard,
} from "./proxy-core.mjs";

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
  "accept-encoding",
]);

const MAX_PENDING_CALLS = 1000;

/**
 * Incremental Server-Sent Events (SSE) parser with bounded event size (`maxFrameBytes`).
 */
export function createSseParser(onEvent, options = {}) {
  const { maxFrameBytes = DEFAULT_MAX_FRAME_BYTES, onError = null } = options;
  const decoder = new StringDecoder("utf8");
  let lineBuf = "";
  let current = { event: null, id: null, retry: null, dataLines: [] };
  let currentBytes = 0;
  let discarding = false;

  function resetEvent() {
    current = { event: null, id: null, retry: null, dataLines: [] };
    currentBytes = 0;
    discarding = false;
  }

  function flushEvent() {
    if (discarding) {
      resetEvent();
      return;
    }
    if (
      current.dataLines.length > 0 ||
      current.event !== null ||
      current.id !== null ||
      current.retry !== null
    ) {
      onEvent({
        event: current.event,
        id: current.id,
        retry: current.retry,
        data: current.dataLines.join("\n"),
      });
    }
    resetEvent();
  }

  function processLine(line) {
    if (line === "") {
      flushEvent();
      return;
    }
    if (discarding) return;
    if (line.startsWith(":")) return; // SSE comment / keepalive

    currentBytes += Buffer.byteLength(line, "utf8") + 1;
    if (currentBytes > maxFrameBytes) {
      discarding = true;
      if (onError) {
        onError({ code: "FRAME_TOO_LARGE", bytes: currentBytes, maxBytes: maxFrameBytes });
      }
      return;
    }

    const colonIdx = line.indexOf(":");
    const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
    let value = colonIdx === -1 ? "" : line.slice(colonIdx + 1);
    if (value.startsWith(" ")) value = value.slice(1);

    if (field === "data") {
      current.dataLines.push(value);
    } else if (field === "event") {
      current.event = value;
    } else if (field === "id") {
      current.id = value;
    } else if (field === "retry") {
      current.retry = value;
    }
  }

  return {
    push(chunk) {
      const text = Buffer.isBuffer(chunk) ? decoder.write(chunk) : String(chunk);
      if (text.length === 0) return;
      lineBuf += text;
      if (lineBuf.length > maxFrameBytes) {
        const lastNl = lineBuf.lastIndexOf("\n");
        if (lastNl === -1) {
          discarding = true;
          if (onError) {
            onError({ code: "FRAME_TOO_LARGE", bytes: lineBuf.length, maxBytes: maxFrameBytes });
          }
          lineBuf = "";
          return;
        }
      }

      let nlIdx;
      while ((nlIdx = lineBuf.indexOf("\n")) !== -1) {
        const line = lineBuf.slice(0, nlIdx).replace(/\r$/, "");
        lineBuf = lineBuf.slice(nlIdx + 1);
        processLine(line);
      }
    },
    end() {
      const tail = decoder.end();
      if (tail) lineBuf += tail;
      let nlIdx;
      while ((nlIdx = lineBuf.indexOf("\n")) !== -1) {
        const line = lineBuf.slice(0, nlIdx).replace(/\r$/, "");
        lineBuf = lineBuf.slice(nlIdx + 1);
        processLine(line);
      }
      if (lineBuf.length > 0) {
        const line = lineBuf.replace(/\r$/, "");
        lineBuf = "";
        processLine(line);
      }
      flushEvent();
    },
  };
}

/**
 * Encodes an SSE event object back into wire format (`\n\n`-terminated).
 */
export function encodeSseEvent(evt) {
  const lines = [];
  if (evt.event !== null && evt.event !== undefined) lines.push(`event: ${evt.event}`);
  if (evt.id !== null && evt.id !== undefined) lines.push(`id: ${evt.id}`);
  if (evt.retry !== null && evt.retry !== undefined) lines.push(`retry: ${evt.retry}`);
  if (typeof evt.data === "string") {
    for (const part of evt.data.split("\n")) {
      lines.push(`data: ${part}`);
    }
  }
  return `${lines.join("\n")}\n\n`;
}

function validateUpstreamUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    // Not echoed: an upstream URL's path or query can carry an API key.
    throw new Error("Invalid upstream URL (it could not be parsed).");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported upstream protocol "${parsed.protocol}". Expected http: or https:.`);
  }
  return parsed;
}

function resolveTargetUrl(upstreamBase, reqUrl) {
  const incoming = new URL(reqUrl || "/", "http://localhost");
  const target = new URL(upstreamBase.toString());
  const basePath = upstreamBase.pathname.replace(/\/+$/, "");

  // RFC 8615 / RFC 9728 /.well-known/* discovery endpoints always live at the origin root
  if (incoming.pathname.startsWith("/.well-known/")) {
    target.pathname = incoming.pathname;
  } else if (incoming.pathname !== "/" && incoming.pathname !== upstreamBase.pathname) {
    if (basePath && incoming.pathname.startsWith(`${basePath}/`)) {
      target.pathname = incoming.pathname;
    } else {
      target.pathname = `${basePath}${incoming.pathname}`;
    }
  }
  if (incoming.search) {
    target.search = incoming.search;
  }
  return target;
}

function filterRequestHeaders(rawHeaders, { forwardCookies = false } = {}) {
  const out = {};
  for (const [k, v] of Object.entries(rawHeaders || {})) {
    const lower = k.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower) || v === undefined) continue;
    if (lower === "cookie" && !forwardCookies) continue;
    out[k] = Array.isArray(v) ? v.join(", ") : String(v);
  }
  return out;
}

function copySafeResponseHeaders(upstreamHeaders, targetRes, overrides = {}) {
  for (const [k, v] of upstreamHeaders.entries()) {
    const lower = k.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower) || lower === "content-encoding") continue;
    targetRes.setHeader(k, v);
  }
  for (const [k, v] of Object.entries(overrides)) {
    targetRes.setHeader(k, v);
  }
}

function readBoundedBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    req.on("data", (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        const err = new Error(`Request body exceeded maxFrameBytes (${maxBytes})`);
        err.code = "FRAME_TOO_LARGE";
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString("utf8"));
    });
    req.on("error", (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

async function readBoundedFetchText(fetchRes, maxBytes) {
  if (!fetchRes.body) return "";
  const reader = fetchRes.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        const err = new Error(`Upstream body exceeded maxFrameBytes (${maxBytes})`);
        err.code = "FRAME_TOO_LARGE";
        throw err;
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks).toString("utf8");
}

/**
 * Starts a local Streamable HTTP / SSE MCP proxy server forwarding traffic to `options.upstream`.
 * Returns `{ server, host, port, url, close() }`.
 */
export async function startHttpProxy(options = {}) {
  if (!options.upstream) {
    throw new Error("startHttpProxy requires an `upstream` URL (e.g. https://mcp.example.com/mcp).");
  }
  const upstreamBase = validateUpstreamUrl(options.upstream);

  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 8787;
  const maxFrameBytes = options.maxFrameBytes ?? DEFAULT_MAX_FRAME_BYTES;
  const stderr = options.stderr ?? process.stderr;
  const auditLog = options.auditLog ?? null;
  const onAuditEntry = options.onAuditEntry ?? null;
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;

  let actualPort = port;
  const guard = createRequestGuard({
    bindHost: host,
    getPort: () => actualPort,
    allowedHosts: options.allowedHosts ?? [],
    allowedOrigins: options.allowedOrigins ?? [],
    originMode: "own",
  });
  // Browser cookies for 127.0.0.1 belong to whatever else runs locally; never hand them to a
  // remote MCP server unless asked to.
  const forwardCookies = options.forwardCookies === true;
  const refusedReasons = new Set();

  const toolGuard =
    options.toolGuard ??
    // The full URL goes in; defaultServerId keeps only the origin and hashes the path + query.
    buildToolGuard(options.toolPinning, { url: upstreamBase.href }, (line) => logStderr(line));
  const baseInspectOpts = resolveInspectOptions({ ...options, toolGuard }, { pseudonymizer: null });
  const explicitPseudonymizer = options.pseudonymizer ?? null;
  // Tool pinning per session: each Mcp-Session-Id gets its own pending tools/list ids and
  // first-use window (SDK clients all start at the same ids, so one shared set lets one
  // session's answer match another's request). Pins and refusals stay shared. Requests without
  // a session id share the base guard, so a refusal still holds across their requests.
  const sessionToolGuards = new WeakMap();
  function toolGuardFor(session) {
    if (!toolGuard || typeof toolGuard.forSession !== "function" || !session) return toolGuard;
    let g = sessionToolGuards.get(session);
    if (!g) {
      g = toolGuard.forSession();
      sessionToolGuards.set(session, g);
    }
    return g;
  }

  function logStderr(msg) {
    if (stderr && !stderr.destroyed && stderr.writable) {
      stderr.write(`[mcp-guard:http] ${msg}\n`);
    }
  }

  const auditLogger = openSafeAuditLogger(auditLog, logStderr);
  const recordAudit = createAuditRecorder(auditLogger, onAuditEntry);
  const sessionStore = createSessionStore({
    maxSessions: options.maxSessions,
    ttlMs: options.sessionTtlMs,
    enablePseudonymizer: baseInspectOpts.pseudonymizePii && !explicitPseudonymizer,
    maxPendingPerSession: MAX_PENDING_CALLS,
  });
  const activeControllers = new Set();

  function getHeaderSessionId(req) {
    const raw = req.headers["mcp-session-id"];
    if (Array.isArray(raw)) return String(raw[0] || "").trim();
    return typeof raw === "string" ? raw.trim() : "";
  }

  function resolveSessionContext(sessionId) {
    if (sessionId) {
      const session = sessionStore.getOrCreate(sessionId);
      const pseudonymizer = explicitPseudonymizer ?? session.pseudonymizer;
      return {
        session,
        pendingCalls: session.pendingCalls,
        inspectOpts: {
          ...baseInspectOpts,
          pseudonymizer,
          toolGuard: toolGuardFor(session),
        },
      };
    }

    // Sessionless request: ephemeral per-request vault, NEVER re-hydrate across anonymous clients
    const ephemeralPseudo =
      explicitPseudonymizer ?? (baseInspectOpts.pseudonymizePii ? createPiiPseudonymizer() : null);
    return {
      session: null,
      pendingCalls: null,
      inspectOpts: {
        ...baseInspectOpts,
        pseudonymizer: ephemeralPseudo,
        rehydrateOutboundPii: explicitPseudonymizer ? baseInspectOpts.rehydrateOutboundPii : false,
      },
    };
  }

  async function sendUpstreamReply(targetUrl, headers, bodyStr) {
    try {
      const upstreamReply = await fetchImpl(targetUrl, {
        method: "POST",
        headers: { ...headers, "content-type": "application/json" },
        body: bodyStr,
        redirect: "manual",
        signal: AbortSignal.timeout(10_000),
      });
      await upstreamReply.body?.cancel();
    } catch (err) {
      logStderr(`upstream_reply_error=${sanitizeLogToken(err?.message || err)}`);
    }
  }

  async function pipeSseResponse(
    upstreamRes,
    clientRes,
    targetUrl,
    reqHeaders,
    fallbackCall,
    sessionInspectOpts,
    pendingTracker,
    leadingReplies = []
  ) {
    copySafeResponseHeaders(upstreamRes.headers, clientRes, {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache",
      connection: "keep-alive",
    });
    clientRes.writeHead(upstreamRes.status);
    if (typeof clientRes.flushHeaders === "function") {
      clientRes.flushHeaders();
    }

    for (const reply of leadingReplies) {
      clientRes.write(encodeSseEvent({ event: "message", data: reply }));
    }

    if (!upstreamRes.body) {
      clientRes.end();
      return;
    }

    const parser = createSseParser(
      (evt) => {
        if (clientRes.destroyed || clientRes.writableEnded) return;

        // Preserve legacy SSE `endpoint` control events untouched (rewriting full upstream origin if present)
        if (evt.event === "endpoint") {
          let rewritten = evt.data;
          if (rewritten.startsWith(upstreamBase.origin)) {
            rewritten = rewritten.slice(upstreamBase.origin.length) || "/";
          }
          clientRes.write(encodeSseEvent({ ...evt, data: rewritten }));
          return;
        }

        if (!evt.data || evt.data.trim().length === 0) {
          clientRes.write(encodeSseEvent(evt));
          return;
        }

        const t0 = performance.now();
        const inspected = inspectFrame(evt.data, "mcp->agent", sessionInspectOpts);
        const latencyMs = performance.now() - t0;

        const correlated =
          inspected.method === null && pendingTracker
            ? pendingTracker.correlate(inspected.id, fallbackCall?.method ?? null, fallbackCall?.tool ?? null)
            : {
                method: inspected.method ?? fallbackCall?.method ?? null,
                tool: inspected.tool ?? fallbackCall?.tool ?? null,
              };

        recordAudit("mcp->agent", inspected, correlated.method, correlated.tool, latencyMs);

        if (inspected.findings.length > 0 || inspected.injectionAlerts.length > 0 || isPreExecutionBlock(inspected.action)) {
          logStderr(
            `dir=mcp->agent transport=sse action=${inspected.action} scrubbed=${inspected.findings.length} injection_alerts=${inspected.injectionAlerts.length}`
          );
        }

        for (const reply of inspected.repliesToUpstream) {
          void sendUpstreamReply(targetUrl, reqHeaders, reply);
        }

        if (inspected.output !== null) {
          clientRes.write(encodeSseEvent({ ...evt, data: inspected.output }));
        }
      },
      {
        maxFrameBytes,
        onError: (err) =>
          logStderr(`dir=mcp->agent transport=sse parser_error=${err.code} bytes=${err.bytes}`),
      }
    );

    const reader = upstreamRes.body.getReader();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        parser.push(Buffer.from(value));
      }
      parser.end();
    } catch (err) {
      if (err?.name !== "AbortError") {
        logStderr(`sse_stream_error=${sanitizeLogToken(err?.message || err)}`);
      }
    } finally {
      reader.releaseLock();
      if (!clientRes.writableEnded && !clientRes.destroyed) {
        clientRes.end();
      }
    }
  }

  const server = http.createServer(async (req, res) => {
    const reqUrl = req.url || "/";

    const refusal = guard.checkHost(req) ?? guard.checkOrigin(req);
    if (refusal) {
      if (!refusedReasons.has(refusal)) {
        // Logged once per reason, without header values (they are attacker-controlled).
        refusedReasons.add(refusal);
        logStderr(`refused=${refusal} (use --allow-host / --allow-origin if this client is legitimate; further refusals of this kind are not logged)`);
      }
      res.writeHead(403, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: {
            code: -32000,
            message:
              refusal === "host_not_allowed"
                ? "Forbidden: Host not allowed by mcp-guard."
                : "Forbidden: Origin not allowed by mcp-guard.",
          },
        })
      );
      return;
    }

    // Built-in readiness endpoint (never exposes query strings or auth headers)
    if (req.method === "GET" && reqUrl === "/_mcp-guard/health") {
      const body = JSON.stringify({
        status: "ok",
        // Origin only: an upstream path or query can carry an API key.
        upstream: upstreamBase.origin,
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(body);
      return;
    }

    const targetUrl = resolveTargetUrl(upstreamBase, reqUrl);
    const forwardHeaders = filterRequestHeaders(req.headers, { forwardCookies });
    const reqSessionId = getHeaderSessionId(req);
    const sessionCtx = resolveSessionContext(reqSessionId);

    const ac = new AbortController();
    activeControllers.add(ac);
    res.on("close", () => {
      activeControllers.delete(ac);
      if (!res.writableEnded) ac.abort();
    });

    try {
      if (req.method === "POST") {
        let rawBody;
        try {
          rawBody = await readBoundedBody(req, maxFrameBytes);
        } catch (err) {
          if (err?.code === "FRAME_TOO_LARGE") {
            logStderr(`dir=agent->mcp error=FRAME_TOO_LARGE max=${maxFrameBytes}`);
            res.writeHead(413, { "content-type": "application/json" });
            res.end(
              JSON.stringify({
                jsonrpc: "2.0",
                id: null,
                error: { code: -32600, message: "Request body exceeds mcp-guard maxFrameBytes limit." },
              })
            );
            return;
          }
          throw err;
        }

        const t0 = performance.now();
        const inbound = inspectFrame(rawBody, "agent->mcp", sessionCtx.inspectOpts);
        const latencyMs = performance.now() - t0;

        recordAudit("agent->mcp", inbound, inbound.method, inbound.tool, latencyMs);

        if (
          inbound.findings.length > 0 ||
          inbound.policyRules.length > 0 ||
          inbound.unparseable ||
          isPreExecutionBlock(inbound.action)
        ) {
          logStderr(
            `dir=agent->mcp method=${sanitizeLogToken(inbound.method)} tool=${sanitizeLogToken(inbound.tool)} action=${inbound.action} scrubbed=${inbound.findings.length}`
          );
        }

        // Pre-execution policy block (single request or all-denied batch): reply directly without touching upstream
        if (
          isPreExecutionBlock(inbound.action) ||
          (inbound.output === null && inbound.repliesToClient.length > 0)
        ) {
          // A refused agent answer to a server request: the server still gets an error for it.
          for (const reply of inbound.repliesToUpstream) {
            await sendUpstreamReply(targetUrl, forwardHeaders, reply);
          }
          if (inbound.repliesToClient.length > 0) {
            const payload = inbound.isBatch
              ? `[${inbound.repliesToClient.join(",")}]`
              : inbound.repliesToClient[0];
            res.writeHead(200, { "content-type": "application/json" });
            res.end(payload);
          } else {
            res.writeHead(204);
            res.end();
          }
          return;
        }

        if (sessionCtx.pendingCalls) {
          if (inbound.isBatch && Array.isArray(inbound.batchItems)) {
            for (const item of inbound.batchItems) {
              if (!isPreExecutionBlock(item.action)) {
                sessionCtx.pendingCalls.remember(item.id, item.method, item.tool);
              }
            }
          } else {
            sessionCtx.pendingCalls.remember(inbound.id, inbound.method, inbound.tool);
          }
        }

        const bodyToSend = inbound.output ?? "";
        const upstreamRes = await fetchImpl(targetUrl, {
          method: "POST",
          headers: forwardHeaders,
          body: bodyToSend,
          redirect: "manual",
          signal: ac.signal,
        });

        // If upstream assigned a new Mcp-Session-Id (e.g. on initialize), bind response inspection to that session
        const respSessionId = (upstreamRes.headers.get("mcp-session-id") || "").trim();
        const outCtx =
          respSessionId && respSessionId !== reqSessionId
            ? resolveSessionContext(respSessionId)
            : sessionCtx;

        const contentType = (upstreamRes.headers.get("content-type") || "").toLowerCase();
        const fallbackCall = { method: inbound.method, tool: inbound.tool };

        if (contentType.includes("text/event-stream")) {
          await pipeSseResponse(
            upstreamRes,
            res,
            targetUrl,
            forwardHeaders,
            fallbackCall,
            outCtx.inspectOpts,
            outCtx.pendingCalls,
            inbound.repliesToClient
          );
          return;
        }

        if (upstreamRes.status === 202 || upstreamRes.status === 204) {
          copySafeResponseHeaders(upstreamRes.headers, res);
          if (inbound.repliesToClient.length > 0) {
            const payload = inbound.isBatch
              ? `[${inbound.repliesToClient.join(",")}]`
              : inbound.repliesToClient[0];
            res.writeHead(200, { "content-type": "application/json" });
            res.end(payload);
            return;
          }
          res.writeHead(upstreamRes.status);
          res.end();
          return;
        }

        const upstreamBody = await readBoundedFetchText(upstreamRes, maxFrameBytes);
        const t1 = performance.now();
        const outbound = inspectFrame(upstreamBody, "mcp->agent", outCtx.inspectOpts);
        const outLatencyMs = performance.now() - t1;

        const correlated =
          outbound.method === null && outCtx.pendingCalls
            ? outCtx.pendingCalls.correlate(outbound.id, fallbackCall.method, fallbackCall.tool)
            : {
                method: outbound.method ?? fallbackCall.method,
                tool: outbound.tool ?? fallbackCall.tool,
              };

        recordAudit("mcp->agent", outbound, correlated.method, correlated.tool, outLatencyMs);

        if (outbound.findings.length > 0 || outbound.injectionAlerts.length > 0 || isPreExecutionBlock(outbound.action)) {
          logStderr(
            `dir=mcp->agent method=${sanitizeLogToken(correlated.method)} tool=${sanitizeLogToken(correlated.tool)} action=${outbound.action} scrubbed=${outbound.findings.length} injection_alerts=${outbound.injectionAlerts.length}`
          );
        }

        for (const reply of outbound.repliesToUpstream) {
          void sendUpstreamReply(targetUrl, forwardHeaders, reply);
        }

        copySafeResponseHeaders(upstreamRes.headers, res);

        // Merge any policy-denied replies from a mixed JSON-RPC batch with upstream JSON responses
        if (inbound.repliesToClient.length > 0) {
          const deniedObjs = inbound.repliesToClient.map((s) => JSON.parse(s));
          let merged = deniedObjs;
          if (outbound.output !== null) {
            try {
              const upParsed = JSON.parse(outbound.output);
              merged = Array.isArray(upParsed)
                ? [...deniedObjs, ...upParsed]
                : [...deniedObjs, upParsed];
            } catch {
              merged = deniedObjs;
            }
          }
          res.writeHead(upstreamRes.status >= 200 && upstreamRes.status < 300 ? 200 : upstreamRes.status, {
            "content-type": "application/json",
          });
          res.end(JSON.stringify(merged));
          return;
        }

        if (outbound.output === null) {
          // Preserve error/auth status codes (e.g. 401 Unauthorized + WWW-Authenticate with empty body);
          // only convert intentionally dropped 2xx responses/notifications to 204 No Content.
          const status =
            outbound.action === "drop" && upstreamRes.status >= 200 && upstreamRes.status < 300
              ? 204
              : upstreamRes.status;
          res.writeHead(status);
          res.end();
          return;
        }

        res.writeHead(upstreamRes.status);
        res.end(outbound.output);
        return;
      }

      if (req.method === "GET") {
        const upstreamRes = await fetchImpl(targetUrl, {
          method: "GET",
          headers: forwardHeaders,
          redirect: "manual",
          signal: ac.signal,
        });
        const contentType = (upstreamRes.headers.get("content-type") || "").toLowerCase();
        if (contentType.includes("text/event-stream")) {
          await pipeSseResponse(
            upstreamRes,
            res,
            targetUrl,
            forwardHeaders,
            null,
            sessionCtx.inspectOpts,
            sessionCtx.pendingCalls
          );
          return;
        }
        const upstreamBody = await readBoundedFetchText(upstreamRes, maxFrameBytes);
        const t1 = performance.now();
        const outbound = inspectFrame(upstreamBody, "mcp->agent", sessionCtx.inspectOpts);
        recordAudit("mcp->agent", outbound, outbound.method, outbound.tool, performance.now() - t1);
        if (isPreExecutionBlock(outbound.action)) logStderr(`dir=mcp->agent action=${outbound.action}`);
        copySafeResponseHeaders(upstreamRes.headers, res);
        res.writeHead(upstreamRes.status);
        res.end(outbound.output ?? "");
        return;
      }

      if (req.method === "DELETE" || req.method === "OPTIONS") {
        const upstreamRes = await fetchImpl(targetUrl, {
          method: req.method,
          headers: forwardHeaders,
          redirect: "manual",
          signal: ac.signal,
        });
        if (req.method === "DELETE" && reqSessionId) {
          sessionStore.delete(reqSessionId);
        }
        const text = await readBoundedFetchText(upstreamRes, maxFrameBytes);
        copySafeResponseHeaders(upstreamRes.headers, res);
        if (req.method === "DELETE" && text.trim().length > 0) {
          const t1 = performance.now();
          const outbound = inspectFrame(text, "mcp->agent", sessionCtx.inspectOpts);
          recordAudit("mcp->agent", outbound, outbound.method, outbound.tool, performance.now() - t1);
          if (isPreExecutionBlock(outbound.action)) logStderr(`dir=mcp->agent action=${outbound.action}`);
          res.writeHead(upstreamRes.status);
          res.end(outbound.output ?? "");
          return;
        }
        res.writeHead(upstreamRes.status);
        res.end(text);
        return;
      }

      res.writeHead(405, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: `Method ${req.method} not allowed` }));
    } catch (err) {
      if (err?.name === "AbortError") return;
      if (err?.code === "FRAME_TOO_LARGE") {
        logStderr(`dir=mcp->agent error=FRAME_TOO_LARGE max=${maxFrameBytes}`);
        if (!res.headersSent) {
          res.writeHead(502, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: null,
              error: { code: -32003, message: "Upstream response exceeded mcp-guard maxFrameBytes limit." },
            })
          );
        }
        return;
      }
      logStderr(`upstream_error=${sanitizeLogToken(err?.message || err)}`);
      if (!res.headersSent) {
        res.writeHead(502, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32003, message: "mcp-guard upstream proxy error." },
          })
        );
      } else if (!res.writableEnded) {
        res.end();
      }
    } finally {
      activeControllers.delete(ac);
    }
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.off("error", reject);
      resolve();
    });
  });

  const addr = server.address();
  actualPort = typeof addr === "object" && addr ? addr.port : port;
  const url = `http://${formatHostForUrl(host)}:${actualPort}`;
  logStderr(`listening=${url} upstream=${upstreamBase.origin} (path not logged)`);

  let closePromise = null;

  return {
    server,
    host,
    port: actualPort,
    url,
    close() {
      if (closePromise) return closePromise;
      closePromise = (async () => {
        for (const controller of activeControllers) {
          controller.abort();
        }
        activeControllers.clear();
        sessionStore.clear();
        const serverClosed = new Promise((resolve) => server.close(() => resolve()));
        if (typeof server.closeAllConnections === "function") {
          server.closeAllConnections();
        }
        await serverClosed;
        if (auditLogger) {
          await auditLogger.close();
        }
      })();
      return closePromise;
    },
  };
}
