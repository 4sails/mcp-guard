/**
 * Internal shared proxy core used by both `src/proxy.mjs` (stdio) and `src/http-proxy.mjs` (HTTP/SSE).
 * Centralizes option normalization, audit recording, sanitized telemetry, pending-call correlation,
 * and bounded per-session PII vault isolation (LRU + TTL).
 */
import { createToolPinGuard, defaultServerId, ensureLockfileSalt } from "./tool-pin.mjs";
import { buildAuditEntry, createAuditLogger } from "./audit.mjs";
import { createPiiPseudonymizer } from "./pseudonymize.mjs";

const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/g;
const DEFAULT_MAX_PENDING = 1000;
const DEFAULT_MAX_SESSIONS = 256;
const DEFAULT_SESSION_TTL_MS = 30 * 60 * 1000; // 30 minutes

/**
 * Strips ASCII control characters / ANSI escapes from untrusted JSON-RPC strings
 * before interpolating into stderr telemetry.
 */
export function sanitizeLogToken(value) {
  if (value === null || value === undefined) return "-";
  return String(value).replace(CONTROL_CHARS_RE, "?");
}

export function mapAuditAction(res) {
  if (
    res.action === "replace" ||
    res.action === "drop_and_reply" ||
    res.action === "policy_denied" ||
    res.action === "secret_blocked" ||
    res.action === "too_deep" ||
    res.action === "inspect_failed"
  ) {
    return "blocked";
  }
  if (res.action === "drop") return "dropped";
  if (res.action === "tainted") return "tainted";
  if (res.findings.length > 0) return "redacted";
  return "allow";
}

export function resolveInspectOptions(options = {}, overrides = {}) {
  const policy = options.policy ?? null;
  // Precedence: explicit option/flag (--no-pii) > the policy's redactPii > any other explicit
  // PII choice (pseudonymize / re-hydrate, by flag or policy, implies redaction) > the
  // low-priority `defaultRedactPii` that `wrap` sets for file/code servers (--default-no-pii).
  const piiChosenElsewhere =
    options.pseudonymizePii !== undefined ||
    Boolean(options.rehydrateOutboundPii) ||
    policy?.redaction?.pseudonymizePii !== undefined ||
    policy?.redaction?.rehydrateOutboundPii !== undefined;
  const redactPii =
    options.redactPii ??
    policy?.redaction?.redactPii ??
    (piiChosenElsewhere ? true : (options.defaultRedactPii ?? true));
  const redactOutboundPii =
    options.redactOutboundPii ?? policy?.redaction?.redactOutboundPii ?? false;
  const rehydrateOutboundPii =
    overrides.rehydrateOutboundPii !== undefined
      ? overrides.rehydrateOutboundPii
      : (options.rehydrateOutboundPii ?? policy?.redaction?.rehydrateOutboundPii ?? false);
  const pseudonymizePii =
    options.pseudonymizePii ??
    policy?.redaction?.pseudonymizePii ??
    Boolean(rehydrateOutboundPii);
  const pseudonymizer =
    overrides.pseudonymizer !== undefined
      ? overrides.pseudonymizer
      : (options.pseudonymizer ?? (pseudonymizePii ? createPiiPseudonymizer() : null));
  const allowEmailDomains =
    options.allowEmailDomains && options.allowEmailDomains.length > 0
      ? options.allowEmailDomains
      : (policy?.redaction?.allowEmailDomains ?? []);
  const disabledRules = options.disabledRules ?? policy?.redaction?.disabledRules ?? null;
  const customRules = options.customRules ?? policy?.redaction?.customRules ?? null;
  const allowPatterns = options.allowPatterns ?? policy?.redaction?.allowPatterns ?? null;
  const blockInjections =
    options.blockInjections ?? policy?.injection?.blockInjections ?? false;
  const blockMinRules = options.blockMinRules ?? policy?.injection?.blockMinRules ?? 2;
  const taintUntrusted =
    options.taintUntrusted ?? policy?.injection?.taintUntrusted ?? true;
  const injectionThreshold =
    options.injectionThreshold ?? policy?.injection?.threshold ?? "medium";
  const rewriteOutboundSecrets =
    options.rewriteOutboundSecrets ?? policy?.redaction?.rewriteOutboundSecrets ?? false;

  return {
    toolGuard: options.toolGuard ?? null,
    rewriteOutboundSecrets,
    redactPii,
    redactOutboundPii,
    pseudonymizePii,
    pseudonymizer,
    rehydrateOutboundPii,
    allowEmailDomains,
    disabledRules,
    customRules,
    allowPatterns,
    blockInjections,
    blockMinRules,
    taintUntrusted,
    injectionThreshold,
    policy,
  };
}

export function createPendingCallTracker(maxEntries = DEFAULT_MAX_PENDING) {
  const map = new Map();
  return {
    remember(id, method, tool) {
      if (id === null || id === undefined || method === null || method === undefined) return;
      const key = String(id);
      if (map.has(key)) map.delete(key);
      else if (map.size >= maxEntries) {
        const oldest = map.keys().next().value;
        map.delete(oldest);
      }
      map.set(key, { method, tool: tool ?? null });
    },
    correlate(id, fallbackMethod = null, fallbackTool = null) {
      if (id !== null && id !== undefined) {
        const key = String(id);
        const hit = map.get(key);
        if (hit) {
          map.delete(key);
          return hit;
        }
      }
      return { method: fallbackMethod, tool: fallbackTool };
    },
    clear() {
      map.clear();
    },
  };
}

/**
 * Bounded LRU + TTL session store isolating per-session PII vaults and pending JSON-RPC call maps
 * by `Mcp-Session-Id` so concurrent HTTP clients can never cross-contaminate re-hydrated PII or audit logs.
 */
export function createSessionStore(options = {}) {
  const {
    maxSessions = DEFAULT_MAX_SESSIONS,
    ttlMs = DEFAULT_SESSION_TTL_MS,
    enablePseudonymizer = false,
    maxPendingPerSession = DEFAULT_MAX_PENDING,
  } = options;

  const sessions = new Map();

  function evictExpired(now) {
    for (const [id, entry] of sessions.entries()) {
      if (now - entry.lastSeen > ttlMs) {
        entry.pseudonymizer?.reset();
        entry.pendingCalls.clear();
        sessions.delete(id);
      }
    }
  }

  return {
    getOrCreate(sessionId) {
      if (typeof sessionId !== "string" || sessionId.length === 0) return null;
      const now = Date.now();
      const existing = sessions.get(sessionId);
      if (existing) {
        if (now - existing.lastSeen > ttlMs) {
          existing.pseudonymizer?.reset();
          existing.pendingCalls.clear();
          sessions.delete(sessionId);
        } else {
          // Refresh LRU position
          sessions.delete(sessionId);
          existing.lastSeen = now;
          sessions.set(sessionId, existing);
          return existing;
        }
      }

      evictExpired(now);
      if (sessions.size >= maxSessions) {
        const oldestKey = sessions.keys().next().value;
        const oldest = sessions.get(oldestKey);
        oldest?.pseudonymizer?.reset();
        oldest?.pendingCalls.clear();
        sessions.delete(oldestKey);
      }

      const created = {
        id: sessionId,
        pseudonymizer: enablePseudonymizer ? createPiiPseudonymizer() : null,
        pendingCalls: createPendingCallTracker(maxPendingPerSession),
        lastSeen: now,
      };
      sessions.set(sessionId, created);
      return created;
    },

    delete(sessionId) {
      if (typeof sessionId !== "string" || sessionId.length === 0) return false;
      const existing = sessions.get(sessionId);
      if (!existing) return false;
      existing.pseudonymizer?.reset();
      existing.pendingCalls.clear();
      return sessions.delete(sessionId);
    },

    clear() {
      for (const entry of sessions.values()) {
        entry.pseudonymizer?.reset();
        entry.pendingCalls.clear();
      }
      sessions.clear();
    },

    size() {
      return sessions.size;
    },
  };
}

export function openSafeAuditLogger(auditLog, logFn) {
  if (!auditLog) return null;
  try {
    return createAuditLogger(auditLog, {
      onError: (err) => logFn(`audit_log_error=${sanitizeLogToken(err?.code || err?.message)}`),
    });
  } catch (err) {
    logFn(
      `audit_log_open_error path=${sanitizeLogToken(auditLog)} message=${sanitizeLogToken(err?.message)}`
    );
    return null;
  }
}

export function createAuditRecorder(auditLogger, onAuditEntry) {
  return function recordAudit(dir, res, method, tool, latencyMs) {
    if (!auditLogger && !onAuditEntry) return;
    if (res.action === "ignore") return;
    const entry = buildAuditEntry({
      dir,
      method,
      tool,
      action: mapAuditAction(res),
      findings: res.findings,
      injectionAlerts: res.injectionAlerts,
      extraRules: res.policyRules,
      latencyMs,
    });
    if (auditLogger) auditLogger.write(entry);
    if (onAuditEntry) onAuditEntry(entry);
  };
}

/** One stderr line per tool-pinning event: rule ids, server id and tool name only. */
export function formatToolPinEvent(event) {
  const parts = [
    `tool_pin=${sanitizeLogToken(event.ruleId)}`,
    `server=${sanitizeLogToken(event.serverId)}`,
    event.tool ? `tool=${sanitizeLogToken(event.tool)}` : null,
    event.fields ? `fields=${event.fields.map(sanitizeLogToken).join(",")}` : null,
    event.findings ? `findings=${event.findings.map(sanitizeLogToken).join(",")}` : null,
    event.error ? `error=${sanitizeLogToken(event.error)}` : null,
    typeof event.count === "number" ? `count=${event.count}` : null,
  ].filter(Boolean);
  return parts.join(" ");
}

/**
 * Builds the tool-pinning guard for a proxy from `toolPinning` settings, or returns `null`
 * when pinning is off (no lockfile). The server id defaults to one derived from the local
 * command line or URL (`source`), never from what the server says about itself.
 * Throws when the lockfile cannot be read.
 */
export function buildToolGuard(toolPinning, source, logLine) {
  if (!toolPinning || !toolPinning.lockfile) return null;
  // The default id is keyed with the lockfile's salt (created on first use).
  const serverId = toolPinning.serverId ?? defaultServerId(source, { salt: ensureLockfileSalt(toolPinning.lockfile) });
  return createToolPinGuard({
    lockfile: toolPinning.lockfile,
    serverId,
    maxToolsPerList: toolPinning.maxToolsPerList,
    mode: toolPinning.mode ?? "block",
    firstUse: toolPinning.firstUse ?? "trust",
    poisoning: toolPinning.poisoning ?? "block",
    log: (event) => logLine(formatToolPinEvent(event)),
  });
}
