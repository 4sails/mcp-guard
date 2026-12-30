/**
 * Host / Origin request validation shared by `mcp-guard ui` and `mcp-guard http-proxy`.
 *
 * Why: a server on 127.0.0.1 is still reachable from any web page the user opens. A page can
 * send cross-origin requests to it, and with DNS rebinding (evil.example re-resolving to
 * 127.0.0.1) it can even read the answers, because the browser then treats the local server as
 * evil.example. The MCP Streamable HTTP transport therefore requires servers to validate
 * `Origin`. Two checks close both holes:
 *
 * 1. Host check: rebinding only works through a DNS name, so the `Host` header must be a
 *    loopback name (or, when deliberately bound to a non-loopback address, an IP literal, the
 *    bind address or an explicitly allowed name).
 * 2. Origin check: when a browser says where a request comes from, that origin must be allowed.
 *    Requests without `Origin` (curl, MCP SDK clients, other non-browser tools) are accepted,
 *    as the MCP spec allows: they cannot be driven by a web page.
 *
 * Zero dependencies; header values are never echoed in responses or logs.
 */
import { isIP } from "node:net";

const LOOPBACK_HOSTNAMES = new Set(["localhost", "127.0.0.1", "::1"]);
const WILDCARD_BINDS = new Set(["", "0.0.0.0", "::", "[::]"]);
const HOST_HEADER_RE = /^[A-Za-z0-9._~\-[\]:]+$/;

function stripBrackets(hostname) {
  return hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
}

/**
 * Returns true for `localhost`, `127.0.0.1` and `::1` (with or without brackets).
 */
export function isLoopbackHostname(hostname) {
  return LOOPBACK_HOSTNAMES.has(stripBrackets(String(hostname || "").trim().toLowerCase()));
}

/**
 * Parses a `Host` header into `{ hostname, port, host }` (hostname lower-case and without
 * IPv6 brackets, port as a number, defaulting to 80; `host` is the normalized `name[:port]`
 * form used by `URL#host`). Returns `null` for anything that is not a plain host[:port].
 */
export function parseHostHeader(value) {
  if (typeof value !== "string" || value.length === 0 || value.length > 255) return null;
  if (!HOST_HEADER_RE.test(value)) return null;
  let url;
  try {
    url = new URL(`http://${value}`);
  } catch {
    return null;
  }
  // `URL` happily drops things like a trailing dot path; insist the round trip is exact.
  if (url.pathname !== "/" || url.username || url.password) return null;
  const hostname = stripBrackets(url.hostname.toLowerCase());
  if (!hostname) return null;
  return { hostname, port: url.port ? Number(url.port) : 80, host: url.host.toLowerCase() };
}

/**
 * Parses an `Origin` header into a normalized origin string (`scheme://host[:port]`) plus its
 * hostname, or `null` for `null` / opaque / malformed origins.
 */
export function parseOrigin(value) {
  if (typeof value !== "string" || value.length === 0 || value === "null") return null;
  let url;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return null;
  if (url.origin === "null") return null;
  return { origin: url.origin.toLowerCase(), hostname: stripBrackets(url.hostname.toLowerCase()), host: url.host.toLowerCase() };
}

function normalizeAllowedHosts(list) {
  const out = new Set();
  for (const raw of list || []) {
    const h = stripBrackets(String(raw).trim().toLowerCase());
    if (h) out.add(h);
  }
  return out;
}

function normalizeAllowedOrigins(list) {
  const out = new Set();
  for (const raw of list || []) {
    const parsed = parseOrigin(String(raw).trim());
    if (!parsed) {
      throw new Error(`Invalid allowed origin "${raw}": expected e.g. https://app.example.com`);
    }
    out.add(parsed.origin);
  }
  return out;
}

/**
 * Builds a request validator for a server bound to `bindHost`.
 *
 * Options:
 * - `bindHost`: the address passed to `listen()`.
 * - `getPort()`: the actual listening port (known only after `listen()`).
 * - `allowedHosts`: extra `Host` names accepted on any port (e.g. a Docker service name).
 * - `allowedOrigins`: extra exact origins accepted (e.g. `https://app.example.com`).
 * - `originMode`: `"same-origin"` (the UI: Origin must be the request's own `http://` origin)
 *   or `"own"` (http-proxy: its own origin over http or https, e.g. behind a TLS terminator).
 *   Other local pages (any `http://localhost:<port>`) are different origins and are refused:
 *   accepting them would let any local web page send blind tool calls. A browser client such
 *   as MCP Inspector must be listed in `allowedOrigins`.
 *
 * `checkHost(req)` and `checkOrigin(req)` return `null` when allowed, otherwise a short reason
 * code safe to log (`host_not_allowed`, `origin_not_allowed`, `cross_site_fetch`).
 */
export function createRequestGuard(options = {}) {
  const {
    bindHost = "127.0.0.1",
    getPort = () => 0,
    allowedHosts = [],
    allowedOrigins = [],
    originMode = "same-origin",
  } = options;

  const bind = stripBrackets(String(bindHost ?? "").trim().toLowerCase());
  const loopbackBind = isLoopbackHostname(bind);
  const wildcardBind = WILDCARD_BINDS.has(bind);
  const hostAllow = normalizeAllowedHosts(allowedHosts);
  const originAllow = normalizeAllowedOrigins(allowedOrigins);

  function checkHost(req) {
    const parsed = parseHostHeader(req.headers.host);
    if (!parsed) return "host_not_allowed";
    if (hostAllow.has(parsed.hostname)) return null;
    if (loopbackBind) {
      // Loopback-only servers: a loopback name *and* our own port. A page on another local
      // port is a different origin; only the user's own tools address us directly.
      return isLoopbackHostname(parsed.hostname) && parsed.port === getPort() ? null : "host_not_allowed";
    }
    // Deliberately exposed (e.g. Docker `--host 0.0.0.0` behind `-p 127.0.0.1:9000:8787`):
    // ports are often remapped, so only the name is checked. IP literals cannot be rebound.
    if (isLoopbackHostname(parsed.hostname)) return null;
    if (isIP(parsed.hostname) !== 0) return null;
    if (!wildcardBind && parsed.hostname === bind) return null;
    return "host_not_allowed";
  }

  function checkOrigin(req) {
    const rawOrigin = req.headers.origin;
    if (rawOrigin === undefined) {
      // No Origin: non-browser client, or a same-origin GET. Browsers that do send
      // Sec-Fetch-Site tell us about cross-site requests even when Origin is missing.
      const site = req.headers["sec-fetch-site"];
      return site === "cross-site" ? "cross_site_fetch" : null;
    }
    const parsed = parseOrigin(Array.isArray(rawOrigin) ? rawOrigin[0] : rawOrigin);
    if (!parsed) return "origin_not_allowed";
    if (originAllow.has(parsed.origin)) return null;
    const ownHost = parseHostHeader(req.headers.host);
    // Own origin. The UI is plain http; the proxy may sit behind a TLS terminator.
    const sameScheme = originMode === "same-origin" ? parsed.origin.startsWith("http:") : true;
    if (ownHost && sameScheme && parsed.host === ownHost.host) return null;
    return "origin_not_allowed";
  }

  return { checkHost, checkOrigin };
}

/**
 * Formats `host:port` as a URL authority, bracketing IPv6 literals (`http://[::1]:8788`).
 */
export function formatHostForUrl(host) {
  const h = String(host);
  return h.includes(":") && !h.startsWith("[") ? `[${h}]` : h;
}
