# Remote Streamable HTTP & SSE Proxy Guide

Use `mcp-guard http-proxy` to place the same secret DLP, PII pseudonymization, `mcp-guard.json` firewall, prompt-injection tainting, and JSONL audit log in front of **remote** MCP servers (such as GitHub, Linear, Atlassian, or internal SaaS MCP gateways).

## 1. Quick Start

```bash
npx -y @4sails/mcp-guard http-proxy \
  --upstream https://mcp.example.com/mcp \
  --port 8787 \
  --policy ./mcp-guard.json \
  --allow-domain yourcompany.com \
  --pseudonymize-pii \
  --audit-log ./mcp-http-audit.jsonl
```

Point your MCP client's remote server URL to `http://127.0.0.1:8787/mcp` (the proxy binds to `127.0.0.1` by default).

Check liveness anytime:
```bash
curl http://127.0.0.1:8787/_mcp-guard/health
```

## 2. Protocol & Security Features

- **Per-session PII & audit isolation:** PII pseudonymizer vaults and `tools/call` pending-call maps are partitioned by `Mcp-Session-Id` (bounded LRU of 256 sessions + 30-minute idle TTL, cleared immediately on `DELETE`). Sessionless requests use ephemeral vaults with outbound re-hydration disabled.
- **OAuth 2.1 pass-through (not authentication):** mcp-guard does not authenticate clients or validate tokens; it forwards the upstream's auth flow unchanged. It preserves exact non-2xx status codes and `WWW-Authenticate` headers (including empty-body `401 Unauthorized` challenges) and routes RFC 9728 `/.well-known/*` discovery paths to the upstream origin root.
- **SSRF redirect protection:** All upstream requests use `redirect: "manual"` so a compromised upstream cannot issue 3xx redirects to internal or cloud-metadata endpoints.
- **SSE & JSON-RPC batch support:** Decodes chunked multi-byte UTF-8 SSE frames safely (`StringDecoder`), merges policy-denied replies into mixed JSON-RPC batch responses, and forwards `Last-Event-ID` on SSE resume.
- **Bounded request size:** Enforces a `16 MiB` default frame cap (`413 Payload Too Large`).
- **Host and Origin validation (DNS-rebinding defence, as the MCP Streamable HTTP spec requires):** a request whose `Host` is not a loopback name (`127.0.0.1`, `localhost`, `[::1]`) on the proxy's port, or whose `Origin` header is present and is not the proxy's own origin, gets `403` with a JSON-RPC error and never reaches the upstream. Other local pages (`http://localhost:<any port>`) count as foreign too, since they could otherwise send blind tool calls. Clients that send no `Origin` (MCP SDKs, Claude Code, Cursor, `curl`) are unaffected. A browser-based client such as MCP Inspector must be allowed explicitly: `--allow-origin http://localhost:6274`. Allow host names with `--allow-host <name>` (any port); both flags are comma-separated or repeatable.
- **No cookies upstream:** the client's `Cookie` header is stripped before the request goes to the remote MCP server (browser cookies for `127.0.0.1` belong to other local apps). Pass `--forward-cookies` if your upstream really needs them. When bound to a non-loopback address (`--host 0.0.0.0`), IP-literal `Host` values are accepted and ports are not compared, because Docker and reverse proxies remap them.

## 3. Running in Docker

```bash
docker build -t mcp-guard .

docker run --rm -p 127.0.0.1:8787:8787 \
  -v "$(pwd)/mcp-guard.json:/config/mcp-guard.json:ro" \
  mcp-guard http-proxy \
    --host 0.0.0.0 \
    --port 8787 \
    --upstream https://mcp.example.com/mcp \
    --policy /config/mcp-guard.json
```

> Always bind `-p 127.0.0.1:8787:8787` (or put an authenticating reverse proxy in front) when running inside Docker.
> Clients reaching the container by a service name (e.g. `http://mcp-guard:8787` in Docker Compose) need `--allow-host mcp-guard`.
