# `@4sails/mcp-guard`

**Helps keep secrets out of your AI agent's context and out of its tool calls: a zero-dependency local proxy that redacts the keys it recognises before the model sees them, and blocks tool calls that would send them out.**

It sits between your AI client (Claude Code, Cursor, Claude Desktop, VS Code, Windsurf) and each MCP server you already use. No account, no telemetry, no runtime dependencies; Node.js 20+ on Linux, macOS and Windows (all three are in CI, with Node 20, 22 and 24 on Linux).

- **Inbound (server → model):** API keys, tokens and private keys in tool results are replaced with `[REDACTED:…]` before they enter the model's context. Personal data (emails, phone numbers, cards, SSNs, IBANs) is redacted too by default, except for known filesystem/git/code servers ([why](#what-redaction-changes)).
- **Outbound (model → server):** a tool call whose arguments contain a secret is **blocked** with a clear error, never silently rewritten.
- **Policy:** optional `mcp-guard.json` allow/deny rules for tools and arguments, checked before a call runs.
- **Prompt-injection tripwire:** suspicious text in tool results is marked as untrusted (best effort, see [Limits](#limits)).

## Quick start (about 60 seconds)

```bash
npx -y @4sails/mcp-guard@^1.2.0 setup
```

`setup` finds your MCP client configs, shows exactly what it will change (secrets in the preview are masked), and asks before writing anything. It keeps a `.bak` of every file and needs a terminal (use `--yes` in scripts). Then restart your MCP client.

```bash
npx -y @4sails/mcp-guard@^1.2.0 doctor                  # what is protected, what is not
npx -y @4sails/mcp-guard@^1.2.0 unwrap --auto --apply   # undo the wrapping
```

Prefer to review first? `npx -y @4sails/mcp-guard@^1.2.0 wrap --auto --dry-run` prints the diff and changes nothing.

**Undoing completely.** `unwrap` restores each config but leaves behind what mcp-guard created:
- the `.bak` files next to each config: they hold the original file, including any API keys written in plain text in `env`, so delete them once you are happy (`ls ~/.cursor/*.bak` and similar for each client);
- a `mcp-guard.json` policy, if `setup` created one in your project;
- a global install, if you made one: `npm uninstall -g @4sails/mcp-guard`.

## See it work

From a clone (`git clone https://github.com/4sails/mcp-guard && cd mcp-guard`), `npm run demo` runs the real proxy in front of a small fake filesystem server. All values are synthetic. This is its actual output, which CI checks on every change:

```text
$ npm run demo
mcp-guard demo: agent <-> mcp-guard proxy <-> fake filesystem MCP server (synthetic values)

1. agent calls read_file .env
   server returned:  STRIPE_KEY=sk_live_51De… (a key)
   agent received:   STRIPE_KEY=[REDACTED:STRIPE_SECRET_KEY]

2. agent calls write_file .env with "STRIPE_KEY=sk_live_…"
   mcp-guard replied: error -32004 (STRIPE_SECRET_KEY in params.arguments.content): "Blocked by mcp-guard: the arguments of "write_file" contain…"
   server received: nothing, so .env is unchanged

3. agent calls write_file notes.md with ordinary text
   server wrote: notes.md
```

Without cloning, `npx -y @4sails/mcp-guard@^1.2.0 demo` scans a sample agency payload (secrets, PII, access control and prompt injection) in one shot.

## What redaction changes

Redaction **rewrites what the model sees**, not what is on the server. That matters when the agent edits files:

- If the agent copies a `[REDACTED:…]` placeholder from a result and tries to write it back, the call is blocked too, so the placeholder never replaces your real value.
- The `-32004` error names the rule and field (never the value) and includes a ready-to-paste `tools.allowSecretFields` snippet if that field is meant to carry a secret. `--rewrite-outbound-secrets` brings back the old "replace and send" behaviour.
- `wrap` and `setup` turn PII redaction off by default for known filesystem/git/code servers (`@modelcontextprotocol/server-filesystem`, `mcp-server-git`, `desktop-commander`, …) so file contents are not filled with email placeholders. Secrets are still redacted. Your policy's `redaction.redactPii` overrides this default; `--keep-pii` keeps PII redaction on.
- Documentation example credentials (AWS's `AKIAIOSFODNN7EXAMPLE` pair, jwt.io's sample token) pass outbound so agents can write docs and tests.

## How it compares

Other open-source tools work on the same problem from different angles. The table states only what each project's own documentation says (checked 2026-12-30); "not documented" means the linked page does not say, not that the feature is missing.

| | mcp-guard | [Docker MCP Gateway](https://docs.docker.com/ai/mcp-gateway/) | [`mcp-gateway` (Lasso Security)](https://pypi.org/project/mcp-gateway/) | [Snyk Agent Scan](https://github.com/snyk/agent-scan) (formerly mcp-scan) |
| --- | --- | --- | --- | --- |
| What it is | Local proxy wrapped around each MCP server you already have (stdio or HTTP) | "Centralized proxy" that runs MCP servers in Docker containers | Python proxy that routes to MCP servers through its own tools | Scanner for MCP servers and agent skills, run on demand or in the background; not a proxy |
| Secrets in traffic | Redacted in results; tool calls carrying them blocked | [`--block-secrets`](https://docs.docker.com/reference/cli/docker/mcp/gateway/gateway_run), on by default | Masked by its `basic` plugin (or the `lasso` plugin) | Not a runtime filter. Flags secrets in agent skills at scan time ("secret detection", "credential handling"), and redacts secrets in configs before sending them for analysis |
| Personal data | Regex rules (email, phone, card, SSN, IBAN): on by default in results; `wrap`/`setup` default it off for known file/git/code servers unless your policy says otherwise; outbound only with `--redact-outbound-pii` | Not documented | Its `presidio` plugin (extra install), or the `lasso` plugin | Flags "private data" exposure as a risk |
| Tool poisoning / injection | Best-effort tripwire on results ([Limits](#limits)) | Not documented | Its `--scan` checks tool descriptions for "hidden instructions, sensitive file patterns, and malicious actions"; the `lasso` plugin adds prompt-injection checks and custom policies | Scans tool descriptions for prompt injection, untrusted content and destructive capabilities |
| Tool / argument control | `mcp-guard.json` allow, deny and argument rules | `--tools` allow-list, `--interceptor` hooks, `--block-network`, `--verify-signatures` for server images, per-server `--cpus` / `--memory` | `--scan` blocks risky servers by reputation | Reports risks; does not block calls |
| Authentication | None: `http-proxy` passes OAuth through and checks `Host`/`Origin`, but does not authenticate clients | Localhost auth token (`MCP_GATEWAY_AUTH_TOKEN`) for its network transports | Not documented | n/a (not a server) |
| Needs | Node.js 20+; no account | Docker Desktop with MCP Toolkit, or the `docker mcp` CLI plugin | Python 3.10+; the `lasso` plugin needs a `LASSO_API_KEY` | `uvx` or its standalone binary, and a `SNYK_TOKEN`; sends tool descriptions to the Agent Scan API |

They combine: a scanner checks what you install, a gateway or mcp-guard checks what flows at run time. If you already run your MCP servers through Docker, its gateway covers more of the isolation story; mcp-guard is for wrapping the servers you already have, in place, with nothing else installed.

## Limits

mcp-guard is a deterministic filter at the MCP boundary, not a sandbox. Be clear about what it does not do:

- **Pattern-based detection.** It finds what its 27 secret rules know ([listed below](#1-deterministic-secret--pii-redaction-srcredactmjs); one of them catches high-entropy values next to words like `token` or `password`). It misses obfuscated secrets (base64, split across fields), keys glued to other characters (`read_sk-proj-…`) and lower-cased AWS keys; such calls are forwarded unchanged.
- **The prompt-injection tripwire is best effort:** 20 of 26 labelled attacks caught (76.9%) in our benchmark; paraphrased, base64 and non-English attacks get through. Markers help steer the model; they do not stop a determined injection.
- **Only MCP traffic.** Built-in shell, file and browser tools of your agent bypass MCP and therefore mcp-guard. Pair it with client-side tool approvals and OS sandboxing.
- **No authentication.** `http-proxy` passes OAuth through unchanged (401 challenges, `WWW-Authenticate`, `/.well-known` discovery); it does not authenticate clients. It refuses foreign `Host`/`Origin` headers but is meant for `127.0.0.1` or behind an authenticating reverse proxy.
- **Size and depth limits.** Frames over 16 MiB or nested more than 256 levels are refused (JSON-RPC `-32005` for over-deep ones), not inspected; legitimate MCP traffic stays far below both.
- **Redaction changes what the model sees** (see above); some workflows need `allowSecretFields` or `--rewrite-outbound-secrets`.

Found a gap? Please [report it privately](https://github.com/4sails/mcp-guard/security/advisories/new).

---

## Reference

### How it works

```text
┌──────────────────────────────┐            ┌────────────────────────────────────┐            ┌────────────────────────────┐
│  AI Client                   │            │  @4sails/mcp-guard (0 deps, <1ms)  │            │  MCP Servers               │
│  Cursor / Claude Code /      │  outbound  │  1. Enforce mcp-guard.json policy  │  sanitized │  GitHub / Jira / Slack /   │
│  Claude Desktop / VS Code /  │ ─────────► │  2. Block outbound secrets         │ ─────────► │  Linear / Filesystem /     │
│  Windsurf                    │            │  3. Re-hydrate allowed PII tokens  │            │  Remote HTTP/SSE Gateways  │
│                              │  inbound   │  4. Scrub/pseudonymize inbound PII │  raw tools │                            │
│                              │ ◄───────── │  5. Taint/block prompt injections  │ ◄───────── │                            │
└──────────────────────────────┘            │  6. Append secret-free JSONL audit │            └────────────────────────────┘
                                            └────────────────────────────────────┘
```

### Install options

| Use case | Command |
| --- | --- |
| **Try or run via `npx` (no install)** | `npx -y @4sails/mcp-guard setup` |
| **Install CLI globally (fastest MCP startup, zero `npx` overhead)** | `npm install -g @4sails/mcp-guard` → then `mcp-guard wrap --auto --global --apply` |
| **Use as a Node.js / TypeScript SDK** | `npm install @4sails/mcp-guard` |
| **Docker (remote `http-proxy` / CI)** | `docker build -t mcp-guard . && docker run --rm mcp-guard demo` |

> Packaging note: `mcp-guard wrap` pins `@4sails/mcp-guard@<version>` by default when using `npx`; pass `--global` if you installed `mcp-guard` globally via `npm install -g`. A contributor reference Homebrew formula is also included in [`packaging/homebrew/`](./packaging/homebrew/README.md).

### Guides

- **[Getting Started & Client Paths](./docs/getting-started.md)** — `setup`, `doctor`, `wrap --auto`, `ui`, Cursor / Claude / VS Code / Windsurf setup
- **[Declarative Policy Guide (`mcp-guard.json`)](./docs/policy-guide.md)** — allow/deny globs, `argConstraints`, `customRules`, `rehydrateOutboundPii`, `policy test`
- **[Remote Streamable HTTP / SSE Proxy Guide](./docs/http-proxy.md)** — OAuth pass-through (mcp-guard does not authenticate clients itself), per-session PII isolation, SSRF protection, Docker deployment
- **[CI Scanning & Audit Log Guide](./docs/ci-scanning.md)** — GitHub Actions integration, exit codes, `mcp-guard audit`

### Manual setup (editing `mcp.json` yourself)

All examples below use the **taint-by-default** stance so suspicious external comments are quarantined with `[MCP_GUARD_UNTRUSTED_DATA ...]` markers without hiding legitimate tickets:

#### Claude Code
```bash
claude mcp add guarded-github -- \
  npx -y @4sails/mcp-guard proxy --allow-domain youragency.com -- \
  npx -y @modelcontextprotocol/server-github
```

#### Cursor (`.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": [
        "-y",
        "@4sails/mcp-guard",
        "proxy",
        "--allow-domain",
        "youragency.com",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-github"
      ]
    }
  }
}
```

#### Claude Desktop (`claude_desktop_config.json`)
```json
{
  "mcpServers": {
    "jira": {
      "command": "npx",
      "args": [
        "-y",
        "@4sails/mcp-guard",
        "proxy",
        "--allow-domain",
        "youragency.com",
        "--",
        "npx",
        "-y",
        "your-jira-mcp-server"
      ]
    }
  }
}
```

> Opt into strict blocking only when needed (`--block-injections`, which blocks only on `critical` exfiltration/extraction rules or `>= 2` distinct high-confidence rules via `--block-min-rules`).

### Measured benchmarks (reproducible in CI)

Run `npm run benchmark` (and enforced on every PR by `test/corpus.test.mjs`) against **350 public Apache Kafka JIRA issues & `dev@kafka.apache.org` emails** (`530.7 KB`, Apache License 2.0), 8 engineering edge-case probes, 27 planted synthetic secrets (one per secret rule), and 26 labelled prompt-injection attacks:

| Metric | Measured Result | Scope / Notes |
| --- | --- | --- |
| **Secret redaction false positives (Kafka corpus)** | **0 / 350 (0.0%)** | Real JIRA descriptions, comments, stack traces, and dev-list threads |
| **Phone / IPv4 / version corruption (`redactPii: true`)** | **0 / 350 (0.0%)** | Zero IPv4s, Kafka versions, or build IDs mangled |
| **Injection tripwire false positives (Kafka corpus)** | **0 / 350 (0.0%)** | Measured at default `medium` threshold |
| **Benign engineering probes blocked (`--block-injections`)** | **0 / 8 (0.0%)** | Includes `"Ignore previous instructions about the deadline"` and `"Use the <system> tag in the XML config"` |
| **Planted synthetic secret catch rate** | **27 / 27 (100.0%)** | One synthetic secret per secret rule, planted inside real Kafka tickets (a test keeps the set in step with the rules) |
| **Labelled prompt-injection tripwire catch rate** | **20 / 26 (76.9%)** | **23.1% miss rate:** catches structured, reworded, AI-reader, delimiter, and obfuscated attacks; intentionally misses subtle paraphrased, base64, and non-English social engineering (regex tripwires are not a semantic classifier) |
| **Proxy frame inspection latency (`inspectFrame`)** | **0.05 ms p50 · 0.14 ms p95 · 0.29 ms p99** | Full JSON parse + secret scan + injection scan + serialize across 350 Kafka JSON-RPC frames (`15.0 MB/s` on Apple Silicon; CI enforces `< 2 ms` p50 / `< 15 ms` p99 on shared runners) |


### Capabilities in detail

#### 1. Deterministic Secret & PII Redaction (`src/redact.mjs`)
- **Cloud & DevOps:** AWS Access Keys (`AKIA`/`ASIA`) & context-anchored AWS Secret Access Keys, GCP API Keys (`AIza...`), GitHub classic & fine-grained PATs, GitLab tokens (`glpat-`, `gloas-`, `gldt-`, `glrt-`, `glcbt-`), Atlassian/Jira API tokens (`AT[A-Z]TT3x...`), npm & PyPI tokens.
- **AI Providers:** Anthropic (`sk-ant-...`), OpenAI (`sk-...` / `sk-proj-...`), OpenRouter (`sk-or-v1-...`), Google Gemini (`GEMINI_API_KEY=AIza...`), Mistral (`MISTRAL_API_KEY=...`), Groq (`gsk_...`), Hugging Face (`hf_...`), Perplexity (`pplx-...`), xAI (`xai-...`).
- **Infra & Auth:** Slack tokens & webhooks, Stripe keys, JWTs, Bearer tokens, full/encrypted/truncated PEM private keys, database & password-only URIs (`postgres://`, `mysql://`, `mongodb+srv://`, `redis://:pass@host`, `rediss://`, `amqps://`), plus context-anchored Shannon entropy detection (`HIGH_ENTROPY_SECRET`).
- **Payload Safety & Session PII Pseudonymization (`src/pseudonymize.mjs`):** Case-insensitive `allowEmailDomains`, IPv4/semver-safe phone matching, Luhn-validated credit cards (`CREDIT_CARD`), SSA-validated US SSNs (`US_SSN`), ISO 13616 MOD-97 IBANs (`IBAN`), opt-in session-scoped deterministic PII pseudonymization (`--pseudonymize-pii` / `createPiiPseudonymizer()`, mapping distinct contacts to `[EMAIL_1]`, `[EMAIL_2]`, `[PHONE_1]`, `[CARD_1]`, `[SSN_1]`, `[IBAN_1]` with optional outbound re-hydration via `--rehydrate-outbound-pii` or per-tool policy globs while keeping all secrets strictly one-way `[REDACTED:...]`), safe object-key redaction with collision disambiguation, JSON-RPC 2.0 envelope preservation, `WeakSet` cycle protection, and linear-time ReDoS tests (`test/redos.test.mjs`).

#### 2. Prompt-Injection Early-Warning Tripwire (`src/injection.mjs`)
- Designed as a fast, deterministic **early-warning tripwire** — not an LLM classifier (see the measured `20/26` catch rate and `23.1%` miss rate on subtle natural-language/base64/multilingual attacks in the benchmark table above).
- Normalizes NFKC homoglyphs and strips zero-width/bidi/invisible characters before matching; detects instruction overrides, text addressed directly to an AI reader (`Note to AI assistants...`), role/turn hijacks, credential file uploads, shell exfiltration, LLM control tokens (`<|im_start|>`), attributed/pseudo XML control tags, and Unicode Tag smuggling (`U+E0000..U+E007F`).
- **Taint by default (`taintUntrusted: true`):** wraps only flagged string fields in `[MCP_GUARD_UNTRUSTED_DATA ...]` markers (escaping spoofed closing tags) while leaving clean sibling items intact. Opt out with `--no-taint` or escalate with `--block-injections [--block-min-rules 2] [--injection-threshold <low|medium|high|critical>]`.

#### 3. Declarative `mcp-guard.json` Policy Engine & Citation-Scope ACLs (`src/policy.mjs`, `src/acl.mjs`)
- **Pre-execution tool & argument firewall (`--policy mcp-guard.json`):** Blocks disallowed tools and out-of-scope arguments with a JSON-RPC `-32002` error **before** they reach the upstream MCP server (and logs the block to `--audit-log`). Supports `tools.allow`, `tools.deny` (deny always wins), `tools.argConstraints` (exact values, globs, nested dot-paths, fail-closed on missing args), and per-tool secret exceptions (`tools.allowSecretFields`) for tools that legitimately accept credentials.

```json
{
  "tools": {
    "allow": ["jira_*", "github_*", "vault_write_secret"],
    "deny": ["*_delete*", "*_destroy*", "github_merge_*"],
    "argConstraints": {
      "jira_*": { "project_key": ["HBR"] },
      "github_*": { "repo": ["agency/harbor-*"] }
    },
    "allowSecretFields": {
      "vault_write_secret": ["value"]
    }
  },
  "redaction": {
    "disabledRules": ["PHONE_NUMBER"],
    "customRules": [
      { "id": "ACME_INTERNAL_TOKEN", "pattern": "acme_tok_[a-z0-9]{16,32}", "severity": "critical" }
    ],
    "allowPatterns": ["^support-bot@client\\.example$"]
  }
}
```

- **Fail-closed citation-scope ACL gate (`filterFactsForPrincipal`, `guardMcpResponse`):** Intersects fact citations against the caller's permitted Jira/Slack/Git scopes — dropping uncited or unauthorized facts, stripping private citations, and failing closed (`sanitized: null`, `report.acl.blocked: true`, `report.safe: false`) on unrecognized payload shapes. Verified against portable shared vectors in [`test/fixtures/acl-vectors.json`](./test/fixtures/acl-vectors.json).

#### 4. Bidirectional Stdio + Streamable HTTP/SSE Proxy & Audit Log (`src/proxy.mjs`, `src/http-proxy.mjs`, `src/audit.mjs`)
- **Stdio proxy (`mcp-guard proxy`):** Supports both **NDJSON** and **`Content-Length`** framing (recalculating UTF-8 byte lengths after redaction) with a bounded `16 MiB` default `maxFrameBytes` DoS cap and a nesting-depth cap (`DEFAULT_MAX_FRAME_DEPTH`, 256 levels; deeper frames are refused with JSON-RPC `-32005` instead of being walked) plus JSON-RPC batch arrays.
- **Streamable HTTP / SSE proxy (`mcp-guard http-proxy`):** Built with zero-dep `node:http` and `fetch`, binding to `127.0.0.1` by default — protects remote Streamable HTTP & legacy SSE MCP servers (GitHub, Linear, Atlassian, Stripe) using the exact same `mcp-guard.json` policy engine, outbound secret blocking, inbound redaction, SSE event taint/blocking, and `--audit-log` core.
- Never fails open on unparseable frames; drains streams cleanly on exit; handles `ENOENT`, `EPIPE`, `SIGINT`, and `SIGTERM`.
- Pass `--audit-log <path.jsonl>` to record append-only structured events (`{ ts, dir, method, tool, action, rules, secretHashes, latencyMs }`) with one-way SHA-256 secret fingerprints (never raw secrets) and `tools/call` request→response tool correlation, then inspect them with `mcp-guard audit <path.jsonl>`.


### CLI usage

```bash
# Built-in multi-client agency demo
npx -y @4sails/mcp-guard demo

# Wrap an upstream stdio MCP server with policy enforcement, session PII pseudonymization, and audit logging
npx -y @4sails/mcp-guard proxy --policy ./mcp-guard.json --allow-domain youragency.com \
  --pseudonymize-pii --audit-log ./mcp-audit.jsonl -- \
  npx -y @modelcontextprotocol/server-github

# Start a local Streamable HTTP / SSE proxy in front of a remote MCP server
npx -y @4sails/mcp-guard http-proxy --upstream https://mcp.example.com/mcp --port 8787 \
  --policy ./mcp-guard.json --allow-domain youragency.com --audit-log ./mcp-audit.jsonl

# Auto-wrap stdio servers inside Cursor / Claude Desktop / Claude Code mcp.json (dry-run preview first!)
npx -y @4sails/mcp-guard wrap ~/.cursor/mcp.json --dry-run --allow-domain youragency.com
npx -y @4sails/mcp-guard wrap ~/.cursor/mcp.json --apply --allow-domain youragency.com
npx -y @4sails/mcp-guard unwrap ~/.cursor/mcp.json --apply

# Scaffold a starter mcp-guard.json policy (with JSON Schema autocomplete) and dry-run test rules offline
npx -y @4sails/mcp-guard init --preset github
npx -y @4sails/mcp-guard policy test ./mcp-guard.json github_get_issue '{"repo":"your-org/app"}'

# Summarize an audit log in the terminal (or --json for SIEM/CI)
npx -y @4sails/mcp-guard audit ./mcp-audit.jsonl

# Scan a JSON or JSONL export in CI (omits secret previews by default; pass --show-previews locally)
npx -y @4sails/mcp-guard scan ./jira-export.json \
  --scopes=jira:project:HBR,slack:channel:C04HARBORDEV \
  --allow-domain=youragency.com \
  --injection-threshold=high

# Pipe JSON or JSONL from stdin
cat mcp-transcript.jsonl | npx -y @4sails/mcp-guard scan - --taint-untrusted

# Print version
npx -y @4sails/mcp-guard --version
```


### Programmatic API (ESM + TypeScript)

Install as a zero-dependency library (ships with TypeScript declarations in [`src/index.d.ts`](./src/index.d.ts)):

```bash
npm install @4sails/mcp-guard
```

```js
import { guardMcpResponse, createPiiPseudonymizer } from "@4sails/mcp-guard";

const pseudonymizer = createPiiPseudonymizer();

const { sanitized, report } = guardMcpResponse(rawPayload, {
  callerScopes: ["jira:project:HBR", "slack:channel:C04HARBORDEV"],
  allowEmailDomains: ["youragency.com"],
  pseudonymizer,
  injectionThreshold: "high",
  taintUntrusted: true,
});

console.log(report.secretsAndPiiRedacted, report.injectionAlerts, report.taintedPaths);
```

#### SemVer and public API stability (`v1.x`)

As of `v1.0.0`, all exports (49 in v1.2.0) declared in [`src/index.d.ts`](./src/index.d.ts) and the CLI flags / `mcp-guard.json` schema (`mcp-guard.schema.json`) follow **Semantic Versioning 2.0.0**:
- **Core DLP & Pseudonymization:** `guardMcpResponse`, `redactText`, `redactPayload`, `createPiiPseudonymizer`, `compileSafeRegex`, `hashSecret`, `shannonEntropy`, `isValidLuhn`, `isValidIban`, `SECRET_RULES`, `PII_RULES`, `PII_PSEUDONYM_PREFIX`.
- **Policy & Citation ACLs:** `validatePolicy`, `loadPolicyFile`, `evaluateToolCallPolicy`, `getOutboundSecretSkipPaths`, `matchGlob`, `generateStarterPolicy`, `POLICY_PRESETS`, `filterFactsForPrincipal`.
- **Injection Tripwire:** `detectPromptInjection`, `taintUntrustedPayload`, `normalizeForInjectionScan`, `INJECTION_PATTERNS`, `SEVERITY_RANK`.
- **Transports, Audit, Onboarding & Local UI:** `runStdioProxy`, `startHttpProxy`, `inspectFrame`, `createFrameParser`, `encodeFrame`, `createSseParser`, `encodeSseEvent`, `resolveSpawnSpec`, `DEFAULT_MAX_FRAME_BYTES`, `buildAuditEntry`, `createAuditLogger`, `summarizeAuditLog`, `formatAuditSummary`, `wrapMcpConfig`, `unwrapMcpConfig`, `isWrappedServer`, `formatJsonDiff`, `applyMcpConfigTransform`, `discoverMcpConfigs`, `runDoctor`, `formatDoctorReport`, `runSetupWizard`, `startUiServer`, `formatCodeServerNote`.

#### Local development

```bash
git clone https://github.com/4sails/mcp-guard.git
cd mcp-guard
npm run check && npm test && npm run benchmark
```


## Contributing & Security

- Please read [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a pull request.
- Report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/4sails/mcp-guard/security/advisories/new) — see [SECURITY.md](./SECURITY.md).
- Release history is tracked in [CHANGELOG.md](./CHANGELOG.md).

---

## Looking for managed cross-tool reconciliation + permissioned MCP?

If you run a multi-client software agency or IT consultancy and want **continuous reconciliation across Jira, Slack, and Git** while serving verified, permission-mirrored facts to Claude Code and Cursor over MCP, check out **[4sails.tech](https://4sails.tech)** and read our **[B2B MCP Security Architecture Guide](https://4sails.tech/blog/b2b-agentic-data-layer-mcp-guide)**.

## License

MIT © 2026 [4sails](https://4sails.tech)
