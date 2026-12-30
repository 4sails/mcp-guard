import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { performance } from "node:perf_hooks";
import { PII_RULES, redactPayload, redactText } from "./redact.mjs";
import { createPiiPseudonymizer } from "./pseudonymize.mjs";
import {
  detectPromptInjection,
  taintUntrustedPayload,
  wrapUntrustedField,
} from "./injection.mjs";
import {
  evaluateToolAccessPolicy,
  evaluateToolArgConstraints,
  getOutboundSecretSkipPaths,
  matchGlob,
} from "./policy.mjs";
import {
  resolveInspectOptions,
  createPendingCallTracker,
  openSafeAuditLogger,
  createAuditRecorder,
  sanitizeLogToken,
  buildToolGuard,
} from "./proxy-core.mjs";
import { DEFAULT_MAX_FRAME_DEPTH, frameTooDeepError, measureJsonDepth } from "./limits.mjs";

const MAX_HEADER_BYTES = 8192;
export const DEFAULT_MAX_FRAME_BYTES = 16 * 1024 * 1024; // 16 MiB DoS cap
const SIGNAL_EXIT_CODES = {
  SIGINT: 130,
  SIGTERM: 143,
  SIGHUP: 129,
};

const CONTENT_LENGTH_PREFIX = "content-length";
const CONTENT_TYPE_PREFIX = "content-type";

function isPartialHeaderPrefix(str) {
  const lower = str.toLowerCase();
  return CONTENT_LENGTH_PREFIX.startsWith(lower) || CONTENT_TYPE_PREFIX.startsWith(lower);
}

/**
 * Byte-accurate incremental parser supporting both NDJSON (\n-delimited)
 * and LSP/MCP Content-Length framed JSON-RPC streams with bounded memory (maxFrameBytes).
 */
export function createFrameParser(onFrame, options = {}) {
  const { maxFrameBytes = DEFAULT_MAX_FRAME_BYTES, onError = null } = options;
  let buf = Buffer.alloc(0);
  let expectedBytes = null;
  let discardingUntilNewline = false;
  let discardingBytesRemaining = 0;

  function emitError(err) {
    if (onError) onError(err);
  }

  function drain() {
    while (buf.length > 0) {
      if (discardingBytesRemaining > 0) {
        if (buf.length <= discardingBytesRemaining) {
          discardingBytesRemaining -= buf.length;
          buf = Buffer.alloc(0);
          return;
        }
        buf = buf.subarray(discardingBytesRemaining);
        discardingBytesRemaining = 0;
        continue;
      }

      if (discardingUntilNewline) {
        const nlIdx = buf.indexOf(0x0a);
        if (nlIdx === -1) {
          buf = Buffer.alloc(0);
          return;
        }
        buf = buf.subarray(nlIdx + 1);
        discardingUntilNewline = false;
        continue;
      }

      if (expectedBytes !== null) {
        if (buf.length < expectedBytes) {
          return;
        }
        const raw = buf.subarray(0, expectedBytes).toString("utf8");
        buf = buf.subarray(expectedBytes);
        expectedBytes = null;
        onFrame({ framing: "content-length", raw });
        continue;
      }

      // Skip stray leading CR/LF between frames
      if (buf[0] === 0x0a || buf[0] === 0x0d) {
        let skip = 0;
        while (skip < buf.length && (buf[skip] === 0x0a || buf[skip] === 0x0d)) {
          skip++;
        }
        buf = buf.subarray(skip);
        continue;
      }

      // Detect Content-Length (or Content-Type preceding Content-Length) header framing
      const probeLen = Math.min(buf.length, CONTENT_LENGTH_PREFIX.length + 1);
      const probe = buf.subarray(0, probeLen).toString("ascii");
      const lowerProbe = probe.toLowerCase();

      if (lowerProbe.startsWith("content-length:") || lowerProbe.startsWith("content-type:")) {
        let sepIdx = buf.indexOf("\r\n\r\n");
        let sepLen = 4;
        if (sepIdx === -1) {
          sepIdx = buf.indexOf("\n\n");
          sepLen = 2;
        }

        if (sepIdx === -1) {
          if (buf.length > MAX_HEADER_BYTES) {
            // Malformed runaway header: drop and discard until next newline to prevent unbounded buffering
            emitError({ code: "HEADER_TOO_LARGE", bytes: buf.length, maxBytes: MAX_HEADER_BYTES });
            buf = Buffer.alloc(0);
            discardingUntilNewline = true;
            return;
          }
          return;
        }

        if (sepIdx > MAX_HEADER_BYTES) {
          emitError({ code: "HEADER_TOO_LARGE", bytes: sepIdx, maxBytes: MAX_HEADER_BYTES });
          buf = buf.subarray(sepIdx + sepLen);
          discardingUntilNewline = true;
          continue;
        }

        const headerText = buf.subarray(0, sepIdx).toString("ascii");
        const match = headerText.match(/content-length\s*:\s*(\d+)/i);
        if (!match) {
          const raw = headerText.replace(/\r/g, "");
          buf = buf.subarray(sepIdx + sepLen);
          onFrame({ framing: "ndjson", raw });
          continue;
        }

        const len = Number.parseInt(match[1], 10);
        if (!Number.isSafeInteger(len) || len < 0) {
          const raw = headerText.replace(/\r/g, "");
          buf = buf.subarray(sepIdx + sepLen);
          onFrame({ framing: "ndjson", raw });
          continue;
        }

        buf = buf.subarray(sepIdx + sepLen);
        if (len > maxFrameBytes) {
          emitError({ code: "FRAME_TOO_LARGE", bytes: len, maxBytes: maxFrameBytes });
          discardingBytesRemaining = len;
          continue;
        }

        expectedBytes = len;
        continue;
      }

      // Wait if buffer could still become "Content-Length:" or "Content-Type:" (no newline yet)
      if (buf.length <= CONTENT_LENGTH_PREFIX.length && isPartialHeaderPrefix(probe)) {
        return;
      }

      // Standard NDJSON framing (\n-delimited)
      const nlIdx = buf.indexOf(0x0a);
      if (nlIdx === -1) {
        if (buf.length > maxFrameBytes) {
          emitError({ code: "FRAME_TOO_LARGE", bytes: buf.length, maxBytes: maxFrameBytes });
          buf = Buffer.alloc(0);
          discardingUntilNewline = true;
        }
        return;
      }
      if (nlIdx > maxFrameBytes) {
        emitError({ code: "FRAME_TOO_LARGE", bytes: nlIdx, maxBytes: maxFrameBytes });
        buf = buf.subarray(nlIdx + 1);
        continue;
      }
      const raw = buf.subarray(0, nlIdx).toString("utf8").replace(/\r$/, "");
      buf = buf.subarray(nlIdx + 1);
      onFrame({ framing: "ndjson", raw });
    }
  }

  return {
    push(chunk) {
      const incoming = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8");
      if (incoming.length === 0) return;

      // Fast path while discarding an already-rejected oversized frame (O(1) memory)
      if (discardingBytesRemaining > 0) {
        if (incoming.length <= discardingBytesRemaining) {
          discardingBytesRemaining -= incoming.length;
          return;
        }
        buf = incoming.subarray(discardingBytesRemaining);
        discardingBytesRemaining = 0;
        drain();
        return;
      }
      if (discardingUntilNewline) {
        const nlIdx = incoming.indexOf(0x0a);
        if (nlIdx === -1) return;
        discardingUntilNewline = false;
        buf = incoming.subarray(nlIdx + 1);
        drain();
        return;
      }

      buf = buf.length === 0 ? incoming : Buffer.concat([buf, incoming]);
      drain();
    },
    end() {
      drain();
      if (discardingUntilNewline || discardingBytesRemaining > 0) {
        buf = Buffer.alloc(0);
        discardingUntilNewline = false;
        discardingBytesRemaining = 0;
        expectedBytes = null;
        return;
      }
      if (expectedBytes !== null && buf.length < expectedBytes) {
        emitError({ code: "TRUNCATED_FRAME", bytes: buf.length, maxBytes: expectedBytes });
        buf = Buffer.alloc(0);
        expectedBytes = null;
        return;
      }
      if (buf.length > 0) {
        if (buf.length > maxFrameBytes) {
          emitError({ code: "FRAME_TOO_LARGE", bytes: buf.length, maxBytes: maxFrameBytes });
          buf = Buffer.alloc(0);
          expectedBytes = null;
          return;
        }
        const raw = buf.toString("utf8").replace(/\r$/, "");
        buf = Buffer.alloc(0);
        expectedBytes = null;
        if (raw.length > 0) {
          onFrame({ framing: "ndjson", raw });
        }
      }
    },
  };
}

/**
 * Encodes a serialized frame string using either NDJSON or Content-Length framing.
 */
export function encodeFrame(payloadStr, framing = "ndjson") {
  if (framing === "content-length") {
    const byteLen = Buffer.byteLength(payloadStr, "utf8");
    return `Content-Length: ${byteLen}\r\n\r\n${payloadStr}`;
  }
  return `${payloadStr}\n`;
}

function sanitizeAlertMetadata(alerts) {
  return alerts.map(({ ruleId, severity, path }) => ({
    ruleId,
    severity,
    path,
  }));
}

function buildBlockedError(id, message, alerts) {
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code: -32001,
      message,
      data: {
        blockedBy: "mcp-guard",
        alertCount: alerts.length,
        alerts: sanitizeAlertMetadata(alerts),
      },
    },
  };
}

function buildPolicyDeniedError(id, tool, ruleId, reason) {
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code: -32002,
      message: `Blocked by mcp-guard policy: ${reason}`,
      data: {
        blockedBy: "mcp-guard",
        ruleId,
        tool,
      },
    },
  };
}

const PII_RULE_IDS = new Set(PII_RULES.map((r) => r.id));

/**
 * JSON-RPC method names are case-sensitive, but servers are not always strict about it; match
 * `tools/call` loosely so `TOOLS/CALL` cannot skip tools.deny or the outbound secret check.
 */
function isToolsCallMethod(method) {
  return typeof method === "string" && method.trim().toLowerCase() === "tools/call";
}

// Credentials published as examples in official documentation (AWS IAM docs, jwt.io). Agents
// copy them into READMEs and tests; they unlock nothing, so outbound tool calls carrying them
// are neither blocked nor rewritten. Exact matches only. Inbound redaction is unchanged.
const DOCUMENTATION_EXAMPLE_CREDENTIALS = [
  ["AKIA", "IOSFODNN7EXAMPLE"].join(""),
  ["wJalrXUtnFEMI", "K7MDENG", "bPxRfiCYEXAMPLEKEY"].join("/"),
  ["je7MtGbClwBF", "2Zp9Utk", "h3yCo8nvbEXAMPLEKEY"].join("/"),
  [
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ",
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
  ].join("."),
];
const DOCUMENTATION_EXAMPLE_PATTERNS = DOCUMENTATION_EXAMPLE_CREDENTIALS.map(
  (v) => new RegExp(`^${v.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")}$`)
);
// mcp-guard's own one-way secret placeholder, as written into redacted tool results.
const REDACTION_PLACEHOLDER_RE = /\[REDACTED:[A-Za-z0-9_.-]{1,64}\]/;
const MAX_LISTED_LOCATIONS = 5;

/**
 * Finds string values under `node` that contain an mcp-guard redaction placeholder. Paths use
 * the same `a.b[0]` form as `redactPayload` findings so `tools.allowSecretFields` applies.
 */
function findPlaceholderPaths(node, path, skipPaths, out, depth = 0) {
  // No silent depth cut-off (that would let a deep placeholder through): frames are refused
  // before inspection when deeper than the limit, and this throws if one still gets here.
  if (depth > DEFAULT_MAX_FRAME_DEPTH) throw frameTooDeepError();
  if (out.length >= 100) return out;
  if (skipPaths && path && skipPaths.has(path)) return out;
  if (typeof node === "string") {
    const m = REDACTION_PLACEHOLDER_RE.exec(node);
    if (m) out.push({ path, placeholder: m[0] });
    return out;
  }
  if (!node || typeof node !== "object") return out;
  if (Array.isArray(node)) {
    node.forEach((item, idx) => findPlaceholderPaths(item, `${path}[${idx}]`, skipPaths, out, depth + 1));
    return out;
  }
  for (const [k, v] of Object.entries(node)) {
    findPlaceholderPaths(v, path ? `${path}.${k}` : k, skipPaths, out, depth + 1);
  }
  return out;
}

/**
 * The error a client gets instead of a silently rewritten tool call. It names the rules and
 * JSON paths so the agent (and the person) can see what to change; it never contains the
 * secret or any part of it.
 */
function buildOutboundSecretError(id, tool, secretFindings, placeholders) {
  // A secret used as the tool *name* (path params.name) must not come back through the label.
  const nameIsSecret = secretFindings.some((f) => f.path === "params.name" || f.path.startsWith("params.name."));
  const safeTool = tool && !nameIsSecret ? tool : null;
  const toolLabel = safeTool ? JSON.stringify(safeTool) : "this tool";
  const rules = [...new Set(secretFindings.map((f) => f.ruleId))];
  // Ready-to-paste exemption: the field paths as tools.allowSecretFields expects them
  // (relative to params.arguments when inside it). Paths only, never values.
  const fields = [
    ...new Set(
      [...secretFindings.map((f) => f.path), ...placeholders.map((p) => p.path)]
        .filter((p) => p && p.startsWith("params.") && !p.startsWith("params.name"))
        .map((p) => (p.startsWith("params.arguments.") ? p.slice("params.arguments.".length) : p))
    ),
  ];
  const allowSecretFields = safeTool && fields.length > 0 ? { [safeTool]: fields } : null;
  const parts = [];
  if (secretFindings.length > 0) {
    const where = secretFindings
      .slice(0, MAX_LISTED_LOCATIONS)
      .map((f) => `${f.ruleId} in ${f.path || "the message"}`)
      .join(", ");
    parts.push(`contain a secret (${where})`);
  }
  if (placeholders.length > 0) {
    const where = placeholders
      .slice(0, MAX_LISTED_LOCATIONS)
      .map((p) => `${p.placeholder} in ${p.path}`)
      .join(", ");
    parts.push(
      `contain an mcp-guard redaction placeholder (${where}), probably copied from an earlier redacted result; sending it would replace the real value with the placeholder`
    );
  }
  const message =
    `Blocked by mcp-guard: the arguments of ${toolLabel} ${parts.join(" and ")}. ` +
    "The call was not sent, so nothing was changed. Keep secrets out of tool arguments " +
    "(for example, reference an environment variable), edit around redacted values instead of " +
    "rewriting them, allow the field with tools.allowSecretFields in mcp-guard.json, or start " +
    "mcp-guard with --rewrite-outbound-secrets to send the call with secrets replaced by placeholders." +
    (allowSecretFields
      ? ` To allow exactly these fields for this tool, add to mcp-guard.json: ${JSON.stringify({ tools: { allowSecretFields } })}`
      : "");
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code: -32004,
      message,
      data: {
        blockedBy: "mcp-guard",
        reason: "outbound_secret",
        tool: safeTool,
        allowSecretFields,
        rules,
        paths: [...new Set(secretFindings.map((f) => f.path))],
        placeholders: placeholders.map((p) => p.path),
      },
    },
  };
}

/**
 * The method / tool name as it may appear in audit logs, stderr and pending-call tracking:
 * secret-scrubbed the same way the -32004 reply scrubs it, so a key used as a tool name never
 * reaches a log (PII is left alone: tool names like "email_send" are not PII).
 */
function safeLabel(value) {
  if (typeof value !== "string" || value.length === 0) return value;
  return redactText(value, { redactPii: false }).text;
}

/** Actions where the message was answered locally and never sent upstream. */
export function isPreExecutionBlock(action) {
  return action === "policy_denied" || action === "secret_blocked" || action === "too_deep" || action === "inspect_failed";
}

function refusalError(id, kind, limit) {
  const message =
    kind === "too_deep"
      ? `Blocked by mcp-guard: the message is nested too deeply (more than ${limit} levels), so it was not inspected or forwarded.`
      : "Blocked by mcp-guard: the message could not be inspected, so it was not forwarded.";
  return { jsonrpc: "2.0", id, error: { code: -32005, message, data: { blockedBy: "mcp-guard", reason: kind } } };
}

const MAX_ENVELOPE_STRING = 1024;

function decodeSmallJsonString(token) {
  if (token.length > MAX_ENVELOPE_STRING) return null;
  try {
    const v = JSON.parse(token);
    return typeof v === "string" ? v : null;
  } catch {
    return null;
  }
}

/**
 * Reads only the JSON-RPC envelope (`id`, `method`, `params.name`) of each top-level message
 * in one linear, non-recursive pass, without building the payload. Used for frames that are
 * too deep to parse safely: `JSON.parse` of a 16 MiB nested array costs hundreds of MB.
 * Tolerates invalid JSON (returns whatever envelopes it saw). Returns
 * `{ isBatch, messages: [{ id, method, tool }] }`.
 */
function scanEnvelopes(raw) {
  const s = String(raw);
  // Only the top levels matter for the envelope (message object, its params object): deeper
  // nesting is just counted, so a 16 MiB run of brackets costs no memory.
  const MAX_TRACKED = 4;
  const stack = []; // { type: "o" | "a", key, expectKey }
  let untracked = 0;
  const messages = [];
  let isBatch = false;
  let cur = null;
  let curDepth = -1;

  const assign = (value) => {
    if (!cur) return;
    const top = stack[stack.length - 1];
    if (stack.length === curDepth && top?.type === "o") {
      if (top.key === "id" && (typeof value === "string" || typeof value === "number")) cur.id = value;
      if (top.key === "method" && typeof value === "string") cur.method = value;
    } else if (
      stack.length === curDepth + 1 &&
      top?.type === "o" &&
      stack[curDepth - 1]?.key === "params" &&
      top.key === "name" &&
      typeof value === "string"
    ) {
      cur.tool = value;
    }
  };

  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === " " || c === "\t" || c === "\n" || c === "\r") continue;
    if (c === "{" || c === "[") {
      if (untracked > 0 || stack.length >= MAX_TRACKED) {
        untracked++;
        continue;
      }
    } else if ((c === "}" || c === "]") && untracked > 0) {
      untracked--;
      continue;
    }
    const top = untracked > 0 ? null : stack[stack.length - 1];
    if (c === "{" || c === "[") {
      if (stack.length === 0 && c === "[") isBatch = true;
      stack.push({ type: c === "{" ? "o" : "a", key: null, expectKey: c === "{" });
      if (c === "{" && stack.length === (isBatch ? 2 : 1)) {
        cur = { id: null, method: null, tool: null };
        messages.push(cur);
        curDepth = stack.length;
      }
      continue;
    }
    if (c === "}" || c === "]") {
      if (stack.length === curDepth) cur = null;
      stack.pop();
      continue;
    }
    if (c === ",") {
      if (top?.type === "o") top.expectKey = true;
      continue;
    }
    if (c === ":") {
      if (top) top.expectKey = false;
      continue;
    }
    if (c === '"') {
      let j = i + 1;
      while (j < s.length && s[j] !== '"') j += s[j] === "\\" ? 2 : 1;
      if (top === null || j - i > MAX_ENVELOPE_STRING + 2) {
        if (top && top.type === "o" && top.expectKey) top.key = null;
        i = j;
        continue; // untracked depth or too long to be an envelope field: skip without copying
      }
      const token = s.slice(i, j + 1);
      i = j;
      if (top?.type === "o" && top.expectKey) {
        top.key = decodeSmallJsonString(token);
      } else {
        const v = decodeSmallJsonString(token);
        if (v !== null) assign(v);
      }
      continue;
    }
    // number / literal
    let j = i;
    while (j < s.length && !",]} \t\n\r".includes(s[j])) j++;
    if (top !== null && j - i <= 32) {
      const token = s.slice(i, j);
      if (/^-?\d{1,16}(?:\.\d+)?$/.test(token)) assign(Number(token));
    }
    i = j - 1;
  }
  return { isBatch, messages };
}

/**
 * Fail-closed answer for a frame mcp-guard will not inspect (too deep, or the inspection
 * itself failed). Nothing of the frame is forwarded. Whoever sent a request gets a -32005
 * error with the same id, so no call hangs: agent requests are answered to the agent, server
 * requests to the server, and a *response* becomes an error response for the side that is
 * waiting for it (the agent's answer to a server request goes to the server as an error).
 * Notifications and frames without a usable id are dropped. Never quotes the frame, and never
 * parses the whole frame (see `scanEnvelopes`).
 */
function refuseFrame(raw, direction, kind, limit) {
  const { isBatch, messages } = scanEnvelopes(raw);
  const repliesToClient = [];
  const repliesToUpstream = [];
  const toAgent = [];
  for (const msg of messages) {
    if (msg.id === null) continue;
    const reply = refusalError(msg.id, kind, limit);
    if (direction === "agent->mcp") {
      // A request goes back to the agent; a response to a server request goes to the server.
      if (msg.method) repliesToClient.push(JSON.stringify(reply));
      else repliesToUpstream.push(JSON.stringify(reply));
    } else if (msg.method) {
      repliesToUpstream.push(JSON.stringify(reply));
    } else {
      toAgent.push(reply);
    }
  }
  const first = messages[0] ?? null;
  return {
    action: kind,
    output: toAgent.length === 0 ? null : JSON.stringify(isBatch ? toAgent : toAgent[0]),
    repliesToUpstream,
    repliesToClient,
    findings: [],
    injectionAlerts: [],
    policyRules: [],
    taintedPaths: [],
    unparseable: messages.length === 0,
    ...(isBatch ? { isBatch: true } : {}),
    id: first?.id ?? null,
    method: safeLabel(first?.method ?? null),
    tool: safeLabel(first?.tool ?? null),
  };
}

function shouldBlockAlerts(alerts, blockMinRules) {
  if (alerts.length === 0) return false;
  if (alerts.some((a) => a.severity === "critical")) return true;
  const distinctRules = new Set(alerts.map((a) => a.ruleId)).size;
  return distinctRules >= blockMinRules;
}

function shouldRehydrateOutbound(parsed, rehydrateOutboundPii) {
  if (!rehydrateOutboundPii) return false;
  if (rehydrateOutboundPii === true) return true;
  if (Array.isArray(rehydrateOutboundPii)) {
    if (
      !parsed ||
      typeof parsed !== "object" ||
      !isToolsCallMethod(parsed.method) ||
      typeof parsed.params?.name !== "string"
    ) {
      return false;
    }
    const toolName = parsed.params.name;
    return rehydrateOutboundPii.some((pattern) => matchGlob(pattern, toolName));
  }
  return false;
}

/**
 * Tool pinning (`options.toolGuard`, see tool-pin.mjs) wraps the normal inspection: calls to
 * stripped or unpinned tools are refused first, and `tools/list` responses are filtered on the
 * raw definitions, before redaction or taint markers change the text that was pinned.
 */
function inspectSingleJsonRpcMessage(parsed, direction, options) {
  const guard = options.toolGuard;
  if (!guard || !parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return inspectSingleJsonRpcMessageInner(parsed, direction, options);
  }
  if (direction === "mcp->agent" && parsed.method === "notifications/tools/list_changed") {
    // Tools added after this are "new", never first use (first-use trust ends here).
    guard.noteListChanged?.();
  }
  if (direction === "agent->mcp" && typeof parsed.method === "string" && parsed.method.trim().toLowerCase() === "tools/list") {
    guard.noteListRequest?.(parsed.id);
  }
  if (direction === "agent->mcp" && isToolsCallMethod(parsed.method)) {
    // A non-string name is refused too: never forwarded past the guard (TOOL_NAME_INVALID).
    const denial = guard.checkCall(parsed.params?.name);
    if (denial) {
      const hasId = parsed.id !== undefined && parsed.id !== null;
      return {
        action: "policy_denied",
        message: null,
        replyToUpstream: null,
        replyToClient: hasId
          ? buildPolicyDeniedError(
              parsed.id,
              typeof parsed.params?.name === "string" ? safeLabel(parsed.params.name) : null,
              denial.ruleId,
              safeLabel(denial.reason)
            )
          : null,
        findings: [],
        injectionAlerts: [],
        policyRules: [denial.ruleId],
        taintedPaths: [],
      };
    }
  }
  // Every response carrying result.tools is reviewed: clients match response ids loosely (the
  // TS SDK by Number(id)), so a server can answer a tools/list with an id the proxy did not
  // expect and still have the client show the list. Only an answer that matches exactly one
  // pending tools/list may pin (first use); any other is reviewed with pinning off.
  if (direction === "mcp->agent" && Array.isArray(parsed.result?.tools)) {
    const matched = typeof guard.takeListResponse === "function" ? guard.takeListResponse(parsed.id) === true : true;
    const reviewed = guard.reviewToolsList(parsed, { pin: matched });
    const res = inspectSingleJsonRpcMessageInner(reviewed.message, direction, options);
    return { ...res, policyRules: [...res.policyRules, ...reviewed.rules] };
  }
  return inspectSingleJsonRpcMessageInner(parsed, direction, options);
}

function inspectSingleJsonRpcMessageInner(parsed, direction, options) {
  const {
    redactPii = true,
    redactOutboundPii = false,
    pseudonymizePii = false,
    pseudonymizer = null,
    rehydrateOutboundPii = false,
    allowEmailDomains = [],
    disabledRules = null,
    customRules = null,
    allowPatterns = null,
    blockInjections = false,
    blockMinRules = 2,
    taintUntrusted = true,
    injectionThreshold = "medium",
    policy = null,
  } = options;
  const rewriteOutboundSecrets =
    options.rewriteOutboundSecrets ?? policy?.redaction?.rewriteOutboundSecrets ?? false;

  const isOutboundToolCall =
    direction === "agent->mcp" &&
    Boolean(policy) &&
    parsed !== null &&
    typeof parsed === "object" &&
    isToolsCallMethod(parsed.method);

  const toolName =
    isOutboundToolCall &&
    parsed.params &&
    typeof parsed.params === "object" &&
    typeof parsed.params.name === "string"
      ? parsed.params.name
      : "";

  // Phase 1: Enforce declarative tools.deny / tools.allow BEFORE redaction or PII re-hydration
  if (isOutboundToolCall) {
    const accessDecision = evaluateToolAccessPolicy(toolName, policy);
    if (!accessDecision.allowed) {
      const hasId = parsed.id !== undefined && parsed.id !== null;
      return {
        action: "policy_denied",
        message: null,
        replyToUpstream: null,
        replyToClient: hasId
          ? buildPolicyDeniedError(parsed.id, toolName || null, accessDecision.ruleId, accessDecision.reason)
          : null,
        findings: [],
        injectionAlerts: [],
        policyRules: [accessDecision.ruleId],
        taintedPaths: [],
      };
    }
  }

  const willRehydrate =
    direction === "agent->mcp" &&
    Boolean(pseudonymizer) &&
    typeof pseudonymizer.rehydratePayload === "function" &&
    shouldRehydrateOutbound(parsed, rehydrateOutboundPii);

  const shouldRedactPii = direction === "agent->mcp" ? redactOutboundPii : redactPii;
  const skipPaths =
    isOutboundToolCall && toolName.length > 0
      ? getOutboundSecretSkipPaths(toolName, policy)
      : null;

  // Redact BEFORE outbound re-hydration so newly introduced raw PII and secrets are always scrubbed,
  // while previously issued session tokens (e.g. [EMAIL_1]) pass through untouched for re-hydration.
  const { sanitized: redactedPayload, findings } = redactPayload(parsed, {
    redactPii: shouldRedactPii,
    pseudonymizePii: willRehydrate ? false : pseudonymizePii,
    pseudonymizer: willRehydrate ? null : pseudonymizer,
    allowEmailDomains,
    disabledRules,
    customRules,
    allowPatterns:
      direction === "agent->mcp"
        ? [...(allowPatterns ?? []), ...DOCUMENTATION_EXAMPLE_PATTERNS]
        : allowPatterns,
    skipPaths,
  });

  // Phase 1b: an outbound tool call carrying a secret is blocked, not silently rewritten.
  // Tools act on their arguments (write_file, git commit, create_or_update_file...), so a
  // rewritten argument means the tool "succeeds" while corrupting the user's data. Same for
  // placeholders the agent copied from a redacted result. Independent of whether a policy is
  // loaded; tools.allowSecretFields exempts fields; --rewrite-outbound-secrets opts back in.
  if (
    !rewriteOutboundSecrets &&
    direction === "agent->mcp" &&
    parsed !== null &&
    typeof parsed === "object" &&
    !Array.isArray(parsed) &&
    isToolsCallMethod(parsed.method)
  ) {
    const callTool = typeof parsed.params?.name === "string" ? parsed.params.name : "";
    const callSkip = skipPaths ?? (policy ? getOutboundSecretSkipPaths(callTool, policy) : null);
    // PII rewriting stays an explicit opt-in (--redact-outbound-pii); only secrets block here.
    const secretFindings = findings.filter((f) => !PII_RULE_IDS.has(f.ruleId));
    const placeholders =
      parsed.params && typeof parsed.params === "object"
        ? findPlaceholderPaths(parsed.params, "params", callSkip && callSkip.size > 0 ? callSkip : null, [])
        : [];
    if (secretFindings.length > 0 || placeholders.length > 0) {
      const hasId = parsed.id !== undefined && parsed.id !== null;
      return {
        action: "secret_blocked",
        message: null,
        replyToUpstream: null,
        replyToClient: hasId
          ? buildOutboundSecretError(parsed.id, callTool || null, secretFindings, placeholders)
          : null,
        findings,
        injectionAlerts: [],
        policyRules: [],
        taintedPaths: [],
      };
    }
  }

  let sanitized = redactedPayload;
  if (willRehydrate) {
    sanitized = pseudonymizer.rehydratePayload(redactedPayload, { skipEnvelope: true }).payload;
  }

  // Phase 2: Enforce tools.argConstraints against the actual outbound arguments (post re-hydration)
  if (isOutboundToolCall) {
    const outboundToolArgs =
      sanitized &&
      typeof sanitized === "object" &&
      sanitized.params &&
      typeof sanitized.params === "object" &&
      sanitized.params.arguments &&
      typeof sanitized.params.arguments === "object"
        ? sanitized.params.arguments
        : {};
    const argDecision = evaluateToolArgConstraints(toolName, outboundToolArgs, policy);
    if (!argDecision.allowed) {
      const hasId = parsed.id !== undefined && parsed.id !== null;
      return {
        action: "policy_denied",
        message: null,
        replyToUpstream: null,
        replyToClient: hasId
          ? buildPolicyDeniedError(parsed.id, toolName || null, argDecision.ruleId, argDecision.reason)
          : null,
        findings,
        injectionAlerts: [],
        policyRules: [argDecision.ruleId],
        taintedPaths: [],
      };
    }
  }

  if (direction === "agent->mcp") {
    return {
      action: "forward",
      message: sanitized,
      replyToUpstream: null,
      replyToClient: null,
      findings,
      injectionAlerts: [],
      policyRules: [],
      taintedPaths: [],
    };
  }

  const injectionAlerts = detectPromptInjection(sanitized, {
    threshold: injectionThreshold,
  });

  if (
    blockInjections &&
    shouldBlockAlerts(injectionAlerts, blockMinRules) &&
    sanitized &&
    typeof sanitized === "object"
  ) {
    const hasId = sanitized.id !== undefined && sanitized.id !== null;
    const hasMethod = typeof sanitized.method === "string";

    if (hasMethod && hasId) {
      // Server-to-client request (e.g. sampling/createMessage): drop toward agent and reply with error to server
      return {
        action: "drop_and_reply",
        message: null,
        replyToUpstream: buildBlockedError(
          sanitized.id,
          "Blocked by mcp-guard: server-to-client request blocked due to indirect prompt injection.",
          injectionAlerts
        ),
        replyToClient: null,
        findings,
        injectionAlerts,
        policyRules: [],
        taintedPaths: [],
      };
    }

    if (hasMethod && !hasId) {
      // Server-to-client notification: drop silently toward agent
      return {
        action: "drop",
        message: null,
        replyToUpstream: null,
        replyToClient: null,
        findings,
        injectionAlerts,
        policyRules: [],
        taintedPaths: [],
      };
    }

    if (hasId) {
      // Standard response to a client request: return sanitized JSON-RPC error without raw injection snippets
      return {
        action: "replace",
        message: buildBlockedError(
          sanitized.id,
          "Blocked by mcp-guard: potential indirect prompt injection detected in upstream MCP response.",
          injectionAlerts
        ),
        replyToUpstream: null,
        replyToClient: null,
        findings,
        injectionAlerts,
        policyRules: [],
        taintedPaths: [],
      };
    }

    // Malformed object with neither id nor method: fail closed and drop
    return {
      action: "drop",
      message: null,
      replyToUpstream: null,
      replyToClient: null,
      findings,
      injectionAlerts,
      policyRules: [],
      taintedPaths: [],
    };
  }

  if (taintUntrusted && injectionAlerts.length > 0) {
    const { tainted, taintedPaths } = taintUntrustedPayload(sanitized, {
      threshold: injectionThreshold,
    });
    return {
      action: "tainted",
      message: tainted,
      replyToUpstream: null,
      replyToClient: null,
      findings,
      injectionAlerts,
      policyRules: [],
      taintedPaths,
    };
  }

  return {
    action: "forward",
    message: sanitized,
    replyToUpstream: null,
    replyToClient: null,
    findings,
    injectionAlerts,
    policyRules: [],
    taintedPaths: [],
  };
}

/**
 * Inspects a single framed JSON-RPC payload (or unparseable raw frame) in either direction.
 * Never fails open on unparseable frames: raw text is always scrubbed with redactText.
 * Never throws: a frame nested deeper than `maxFrameDepth` (default
 * `DEFAULT_MAX_FRAME_DEPTH`), or one whose inspection fails, is refused with action
 * `too_deep` / `inspect_failed` (see `refuseFrame`) instead of crashing the proxy.
 */
export function inspectFrame(raw, direction, options = {}) {
  // Anything but a positive integer would silently disable the check (NaN compares false).
  const limit =
    Number.isInteger(options.maxFrameDepth) && options.maxFrameDepth > 0 ? options.maxFrameDepth : DEFAULT_MAX_FRAME_DEPTH;
  if (typeof raw === "string" && measureJsonDepth(raw, limit) > limit) {
    return refuseFrame(raw, direction, "too_deep", limit);
  }
  try {
    return inspectFrameUnchecked(raw, direction, options);
  } catch (err) {
    return refuseFrame(raw, direction, err?.code === "FRAME_TOO_DEEP" ? "too_deep" : "inspect_failed", limit);
  }
}

function inspectFrameUnchecked(raw, direction, options = {}) {
  const {
    redactPii = true,
    redactOutboundPii = false,
    pseudonymizePii = false,
    pseudonymizer = null,
    allowEmailDomains = [],
    disabledRules = null,
    customRules = null,
    allowPatterns = null,
    blockInjections = false,
    blockMinRules = 2,
    taintUntrusted = true,
    injectionThreshold = "medium",
  } = options;

  if (typeof raw !== "string" || raw.trim().length === 0) {
    return {
      action: "ignore",
      output: null,
      repliesToUpstream: [],
      repliesToClient: [],
      findings: [],
      injectionAlerts: [],
      policyRules: [],
      taintedPaths: [],
      unparseable: false,
      id: null,
      method: null,
      tool: null,
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    // Fail-closed redaction: NEVER forward unparseable lines unredacted
    const shouldRedactPii = direction === "agent->mcp" ? redactOutboundPii : redactPii;
    const { text: redacted, findings } = redactText(raw, {
      redactPii: shouldRedactPii,
      pseudonymizePii,
      pseudonymizer,
      allowEmailDomains,
      disabledRules,
      customRules,
      allowPatterns,
    });
    const injectionAlerts =
      direction === "mcp->agent"
        ? detectPromptInjection(redacted, { threshold: injectionThreshold })
        : [];

    if (
      direction === "mcp->agent" &&
      blockInjections &&
      shouldBlockAlerts(injectionAlerts, blockMinRules)
    ) {
      return {
        action: "drop",
        output: null,
        repliesToUpstream: [],
        repliesToClient: [],
        findings,
        injectionAlerts,
        policyRules: [],
        taintedPaths: [],
        unparseable: true,
        id: null,
        method: null,
        tool: null,
      };
    }

    if (direction === "mcp->agent" && taintUntrusted && injectionAlerts.length > 0) {
      return {
        action: "tainted",
        output: wrapUntrustedField(redacted, injectionAlerts),
        repliesToUpstream: [],
        repliesToClient: [],
        findings,
        injectionAlerts,
        policyRules: [],
        taintedPaths: [""],
        unparseable: true,
        id: null,
        method: null,
        tool: null,
      };
    }

    return {
      action: "forward",
      output: redacted,
      repliesToUpstream: [],
      repliesToClient: [],
      findings,
      injectionAlerts,
      policyRules: [],
      taintedPaths: [],
      unparseable: true,
      id: null,
      method: null,
      tool: null,
    };
  }

  // Handle JSON-RPC batch arrays
  if (Array.isArray(parsed)) {
    const outBatch = [];
    const repliesToUpstream = [];
    const repliesToClient = [];
    const allFindings = [];
    const allAlerts = [];
    const allPolicyRules = [];
    const allTaintedPaths = [];
    const batchItems = [];
    let blockedCount = 0;
    let policyDeniedCount = 0;
    let taintedCount = 0;

    for (const item of parsed) {
      const res = inspectSingleJsonRpcMessage(item, direction, options);
      const itemMethod =
        item && typeof item === "object" && typeof item.method === "string" ? item.method : null;
      const itemTool =
        isToolsCallMethod(itemMethod) &&
        item.params &&
        typeof item.params === "object" &&
        typeof item.params.name === "string"
          ? item.params.name
          : null;
      const itemId =
        item && typeof item === "object" && item.id !== undefined && item.id !== null
          ? item.id
          : null;
      batchItems.push({ id: itemId, method: safeLabel(itemMethod), tool: safeLabel(itemTool), action: res.action });

      allFindings.push(...res.findings);
      allAlerts.push(...res.injectionAlerts);
      allPolicyRules.push(...res.policyRules);
      allTaintedPaths.push(...res.taintedPaths);
      if (res.replyToUpstream) {
        repliesToUpstream.push(JSON.stringify(res.replyToUpstream));
      }
      if (res.replyToClient) {
        repliesToClient.push(JSON.stringify(res.replyToClient));
      }
      if (res.action === "tainted") taintedCount++;
      if (isPreExecutionBlock(res.action)) policyDeniedCount++;
      if (res.message !== null) {
        outBatch.push(res.message);
      } else {
        blockedCount++;
      }
    }

    let action = "forward";
    if (outBatch.length === 0 && policyDeniedCount > 0) {
      action = batchItems.some((b) => b.action === "policy_denied") ? "policy_denied" : "secret_blocked";
    }
    else if (outBatch.length === 0) action = "drop";
    else if (blockedCount > 0) action = "replace";
    else if (taintedCount > 0) action = "tainted";

    return {
      action,
      output: outBatch.length > 0 ? JSON.stringify(outBatch) : null,
      repliesToUpstream,
      repliesToClient,
      findings: allFindings,
      injectionAlerts: allAlerts,
      policyRules: allPolicyRules,
      taintedPaths: allTaintedPaths,
      unparseable: false,
      isBatch: true,
      batchItems,
      id: null,
      method: null,
      tool: null,
    };
  }

  const res = inspectSingleJsonRpcMessage(parsed, direction, options);
  const method =
    parsed && typeof parsed === "object" && typeof parsed.method === "string"
      ? parsed.method
      : null;
  const tool =
    isToolsCallMethod(method) &&
    parsed.params &&
    typeof parsed.params === "object" &&
    typeof parsed.params.name === "string"
      ? parsed.params.name
      : null;
  const id =
    parsed && typeof parsed === "object" && parsed.id !== undefined && parsed.id !== null
      ? parsed.id
      : null;

  return {
    action: res.action,
    output: res.message !== null ? JSON.stringify(res.message) : null,
    repliesToUpstream: res.replyToUpstream ? [JSON.stringify(res.replyToUpstream)] : [],
    repliesToClient: res.replyToClient ? [JSON.stringify(res.replyToClient)] : [],
    findings: res.findings,
    injectionAlerts: res.injectionAlerts,
    policyRules: res.policyRules,
    taintedPaths: res.taintedPaths,
    unparseable: false,
    id,
    method: safeLabel(method),
    tool: safeLabel(tool),
  };
}

function safeWrite(stream, data) {
  if (!stream || stream.destroyed || !stream.writable) return false;
  try {
    stream.write(data);
    return true;
  } catch (err) {
    if (err && (err.code === "EPIPE" || err.code === "ERR_STREAM_DESTROYED")) {
      return false;
    }
    throw err;
  }
}

function mapAuditAction(res) {
  if (
    res.action === "replace" ||
    res.action === "drop_and_reply" ||
    isPreExecutionBlock(res.action)
  ) {
    return "blocked";
  }
  if (res.action === "drop") return "dropped";
  if (res.action === "tainted") return "tainted";
  if (res.findings.length > 0) return "redacted";
  return "allow";
}

const MAX_PENDING_CALLS = 1000;
const WINDOWS_CMD_SHIMS = new Set(["npx", "npm", "pnpm", "yarn", "corepack"]);
const UNSAFE_SPAWN_CONTROL_RE = /[\r\n\0]/;
const UNSAFE_WIN_CMD_CHARS_RE = /["%]/;

function assertNoControlChars(value, label) {
  if (UNSAFE_SPAWN_CONTROL_RE.test(value)) {
    throw new Error(`Unsafe spawn ${label}: control characters (\\r, \\n, \\0) are not allowed.`);
  }
}

function resolveWindowsNodeShimJs(base) {
  const nodeDir = dirname(process.execPath);
  const candidates =
    base === "npx"
      ? [join(nodeDir, "node_modules", "npm", "bin", "npx-cli.js")]
      : base === "npm"
        ? [join(nodeDir, "node_modules", "npm", "bin", "npm-cli.js")]
        : [];
  for (let i = 0; i < candidates.length; i++) {
    if (existsSync(candidates[i])) return candidates[i];
  }
  return null;
}

function quoteWinCmdArg(arg) {
  const str = String(arg);
  assertNoControlChars(str, "argument");
  if (UNSAFE_WIN_CMD_CHARS_RE.test(str)) {
    throw new Error(
      'Unsafe Windows batch argument: characters `"` and `%` are rejected for .cmd/.bat shims to prevent cmd.exe injection.'
    );
  }
  if (str.length === 0) return '""';
  return /[\s&|<>()^!]/.test(str) ? `"${str}"` : str;
}

/**
 * Resolves a safe cross-platform `child_process.spawn` spec.
 * - Rejects `\r`, `\n`, and `\0` in command/args on all platforms.
 * - On Windows, resolves `npx`/`npm` to their bundled `.js` CLI under `process.execPath`
 *   when available (`shell: false`, zero `cmd.exe`), and for arbitrary `.cmd`/`.bat` shims
 *   routes through `ComSpec /d /s /c` while rejecting `"` and `%` to prevent cmd.exe injection.
 */
export function resolveSpawnSpec(command, args = [], platform = process.platform) {
  if (typeof command === "string") {
    assertNoControlChars(command, "command");
  }
  const safeArgs = Array.isArray(args) ? args.map(String) : [];
  for (let i = 0; i < safeArgs.length; i++) {
    assertNoControlChars(safeArgs[i], "argument");
  }

  if (platform !== "win32" || typeof command !== "string" || command.length === 0) {
    return { command, args: safeArgs, options: {} };
  }

  const base = command.replace(/^.*[\\/]/, "").toLowerCase();
  const isBatchShim =
    WINDOWS_CMD_SHIMS.has(base) || base.endsWith(".cmd") || base.endsWith(".bat");

  if (!isBatchShim) {
    return { command, args: safeArgs, options: {} };
  }

  if (base === "npx" || base === "npm") {
    const jsEntry = resolveWindowsNodeShimJs(base);
    if (jsEntry) {
      return {
        command: process.execPath,
        args: [jsEntry, ...safeArgs],
        options: { windowsHide: true },
      };
    }
  }

  const comSpec = process.env.ComSpec || "cmd.exe";
  const resolvedCmd = WINDOWS_CMD_SHIMS.has(base) ? `${command}.cmd` : command;
  const cmdLine = [quoteWinCmdArg(resolvedCmd), ...safeArgs.map(quoteWinCmdArg)].join(" ");

  return {
    command: comSpec,
    args: ["/d", "/s", "/c", `"${cmdLine}"`],
    options: {
      windowsVerbatimArguments: true,
      windowsHide: true,
    },
  };
}

/**
 * Wraps any stdio MCP server process as a bidirectional JSON-RPC firewall:
 * - Enforces declarative mcp-guard.json tool/argument policies before upstream execution.
 * - Inspects stdin (agent -> MCP) to block outbound secret leaks (opt-in PII via redactOutboundPii).
 * - Inspects stdout (MCP -> agent) to scrub secrets/PII and taint/block indirect prompt injections.
 * - Supports bounded NDJSON and Content-Length framing (maxFrameBytes) and never fails open.
 * - Optionally writes append-only structured JSONL audit logs (never raw secrets).
 * - Drains child stdout and audit log completely before exiting and forwards SIGINT/SIGTERM cleanly.
 * - Audit telemetry is written strictly to stderr so stdout stays valid MCP JSON-RPC.
 */
export function runStdioProxy(command, args = [], options = {}) {
  const maxFrameBytes = options.maxFrameBytes ?? DEFAULT_MAX_FRAME_BYTES;

  const {
    auditLog = null,
    onAuditEntry = null,
    input = process.stdin,
    output = process.stdout,
    stderr = process.stderr,
    exit = (code) => process.exit(code),
    forwardSignals = true,
  } = options;

  // Function declarations below (logAudit) are hoisted, so the guard can log through them.
  const toolGuard =
    options.toolGuard ?? buildToolGuard(options.toolPinning, { command, args }, (line) => logAudit(line));
  const inspectOpts = resolveInspectOptions({ ...options, toolGuard });

  function logAudit(line) {
    safeWrite(stderr, `[mcp-guard] ${line}\n`);
  }

  const auditLogger = openSafeAuditLogger(auditLog, logAudit);

  let child;
  try {
    const spec = resolveSpawnSpec(command, args);
    child = spawn(spec.command, spec.args, {
      stdio: ["pipe", "pipe", "inherit"],
      env: process.env,
      ...spec.options,
    });
  } catch (err) {
    const code = err?.code === "ENOENT" ? 127 : err?.code === "EACCES" || err?.code === "EPERM" ? 126 : 1;
    logAudit(
      `spawn_error command=${sanitizeLogToken(command)} code=${sanitizeLogToken(err?.code || "UNKNOWN")} message=${sanitizeLogToken(err?.message)}`
    );
    if (auditLogger) {
      auditLogger.close().finally(() => exit(code));
    } else {
      exit(code);
    }
    return null;
  }

  let finished = false;
  let stdoutEnded = false;
  let childClosed = false;
  let exitCode = 0;
  const pendingCalls = createPendingCallTracker(MAX_PENDING_CALLS);
  const recordAudit = createAuditRecorder(auditLogger, onAuditEntry);

  function onSignal(signal) {
    if (!child.killed && child.exitCode === null && child.signalCode === null) {
      try {
        child.kill(signal);
      } catch {
        // Child already gone
      }
    }
  }

  function cleanupSignals() {
    if (forwardSignals) {
      process.off("SIGINT", onSignal);
      process.off("SIGTERM", onSignal);
    }
  }

  function finish(code) {
    if (finished) return;
    finished = true;
    cleanupSignals();
    if (auditLogger) {
      auditLogger.close().finally(() => exit(code));
    } else {
      exit(code);
    }
  }

  function maybeFinish() {
    if (stdoutEnded && childClosed) {
      finish(exitCode);
    }
  }

  if (forwardSignals) {
    process.on("SIGINT", onSignal);
    process.on("SIGTERM", onSignal);
  }

  // Handle EPIPE gracefully on both downstream output and upstream child stdin
  child.stdin.on("error", (err) => {
    if (err && (err.code === "EPIPE" || err.code === "ERR_STREAM_DESTROYED")) {
      return;
    }
    logAudit(`upstream_stdin_error=${err?.code || err?.message}`);
  });

  const onOutputError = (err) => {
    if (err && (err.code === "EPIPE" || err.code === "ERR_STREAM_DESTROYED")) {
      onSignal("SIGTERM");
      finish(0);
      return;
    }
    logAudit(`downstream_stdout_error=${err?.code || err?.message}`);
  };
  output.on("error", onOutputError);

  // Direction 1: agent -> MCP (stdin -> child.stdin)
  const inboundParser = createFrameParser(
    ({ framing, raw }) => {
      const t0 = performance.now();
      const res = inspectFrame(raw, "agent->mcp", inspectOpts);
      const latencyMs = performance.now() - t0;

      if (res.isBatch && Array.isArray(res.batchItems)) {
        for (const item of res.batchItems) {
          if (!isPreExecutionBlock(item.action)) {
            pendingCalls.remember(item.id, item.method, item.tool);
          }
        }
      } else if (!isPreExecutionBlock(res.action)) {
        pendingCalls.remember(res.id, res.method, res.tool);
      }

      recordAudit("agent->mcp", res, res.method, res.tool, latencyMs);

      if (
        res.findings.length > 0 ||
        res.policyRules.length > 0 ||
        res.unparseable ||
        isPreExecutionBlock(res.action)
      ) {
        const parts = [
          "dir=agent->mcp",
          res.method ? `method=${sanitizeLogToken(res.method)}` : null,
          res.tool ? `tool=${sanitizeLogToken(res.tool)}` : null,
          res.action !== "forward" ? `action=${res.action}` : null,
          res.policyRules.length > 0 ? `policy=${res.policyRules.join(",")}` : null,
          res.unparseable ? "unparseable_frame=true" : null,
          `scrubbed=${res.findings.length}`,
        ].filter(Boolean);
        logAudit(parts.join(" "));
      }

      for (const reply of res.repliesToClient) {
        safeWrite(output, encodeFrame(reply, framing));
      }
      // e.g. the agent answered a server request with a refused (too-deep) frame: the server
      // still gets an error for its request id instead of waiting forever.
      for (const reply of res.repliesToUpstream) {
        safeWrite(child.stdin, encodeFrame(reply, framing));
      }

      if (res.output !== null) {
        safeWrite(child.stdin, encodeFrame(res.output, framing));
      }
    },
    {
      maxFrameBytes,
      onError: (err) =>
        logAudit(`dir=agent->mcp parser_error=${err.code} bytes=${err.bytes} max=${err.maxBytes}`),
    }
  );

  const onInputData = (chunk) => inboundParser.push(chunk);
  const onInputEnd = () => {
    inboundParser.end();
    if (!child.stdin.destroyed && child.stdin.writable) {
      child.stdin.end();
    }
  };
  input.on("data", onInputData);
  input.on("end", onInputEnd);

  // Direction 2: MCP -> agent (child.stdout -> output)
  const outboundParser = createFrameParser(
    ({ framing, raw }) => {
      const t0 = performance.now();
      const res = inspectFrame(raw, "mcp->agent", inspectOpts);
      const latencyMs = performance.now() - t0;

      const correlated =
        res.id !== null && res.method === null
          ? pendingCalls.correlate(res.id, null, null)
          : { method: res.method, tool: res.tool };
      const correlatedMethod = correlated.method;
      const correlatedTool = correlated.tool;

      recordAudit("mcp->agent", res, correlatedMethod, correlatedTool, latencyMs);

      if (
        res.findings.length > 0 ||
        res.injectionAlerts.length > 0 ||
        res.unparseable ||
        isPreExecutionBlock(res.action)
      ) {
        const parts = [
          "dir=mcp->agent",
          correlatedMethod ? `method=${sanitizeLogToken(correlatedMethod)}` : null,
          correlatedTool ? `tool=${sanitizeLogToken(correlatedTool)}` : null,
          res.action !== "forward" ? `action=${res.action}` : null,
          res.unparseable ? "unparseable_frame=true" : null,
          `scrubbed=${res.findings.length}`,
          `injection_alerts=${res.injectionAlerts.length}`,
        ].filter(Boolean);
        logAudit(parts.join(" "));
      }

      for (const reply of res.repliesToUpstream) {
        safeWrite(child.stdin, encodeFrame(reply, framing));
      }

      if (res.output !== null) {
        safeWrite(output, encodeFrame(res.output, framing));
      }
    },
    {
      maxFrameBytes,
      onError: (err) =>
        logAudit(`dir=mcp->agent parser_error=${err.code} bytes=${err.bytes} max=${err.maxBytes}`),
    }
  );

  child.stdout.on("data", (chunk) => outboundParser.push(chunk));
  child.stdout.on("end", () => {
    outboundParser.end();
    stdoutEnded = true;
    maybeFinish();
  });

  child.on("error", (err) => {
    input.off("data", onInputData);
    input.off("end", onInputEnd);
    output.off("error", onOutputError);
    logAudit(`spawn_error command=${command} code=${err?.code || "UNKNOWN"} message=${err?.message}`);
    const code = err?.code === "ENOENT" ? 127 : err?.code === "EACCES" || err?.code === "EPERM" ? 126 : 1;
    finish(code);
  });

  // Wait for "close" (not "exit") + stdout drain so buffered JSON-RPC frames are never truncated
  child.on("close", (code, signal) => {
    input.off("data", onInputData);
    input.off("end", onInputEnd);
    output.off("error", onOutputError);
    if (code !== null) {
      exitCode = code;
    } else if (signal) {
      exitCode = SIGNAL_EXIT_CODES[signal] ?? 1;
    } else {
      exitCode = 0;
    }
    childClosed = true;
    maybeFinish();
  });

  return child;
}
