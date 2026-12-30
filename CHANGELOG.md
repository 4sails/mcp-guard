# Changelog

All notable changes to `@4sails/mcp-guard` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Tool pinning and tool-poisoning rules (#38; `src/tool-pin.mjs`, `src/tool-lock.mjs`, `docs/tool-pinning.md`):** `proxy` / `http-proxy --lockfile <path>` (or policy `toolPinning`) pins a SHA-256 of each tool's description, input schema and title/annotations/output schema per server. A tool that changed (rug pull), was never pinned, or whose description looks poisoned (hidden instruction tags, invisible Unicode, "ignore previous instructions", "do not tell the user", cross-tool directives, exfiltration URLs, sensitive file paths) is stripped from `tools/list` and its calls refused with `-32002` (`TOOL_DRIFT_DETECTED`, `TOOL_UNPINNED`, `TOOL_POISONING_SUSPECTED`), or only reported with `--pin-mode warn`. First use pins a server's clean tools automatically (`--pin-first-use block` to require approval), and never pins a flagged tool. New `mcp-guard lock` command pins (`--update` re-approves, `--forget` drops a server); `wrap --lockfile` pins every wrapped server under its config name.
  - The whole tool object is pinned, and every string and property name in it is scanned (all rules linear; texts over 64 KiB flagged).
  - HTTP server ids keep only the origin and a keyed hash (HMAC, random per-lockfile salt) of the path and query, with no URL path in the lockfile or logs. First-use trust of a new id is announced on stderr (`TOOL_PIN_NEW_SERVER`).
  - Tool names are scanned and must be 1-128 visible characters without whitespace or `< >` (`TOOL_MALFORMED`); lists over 1,000 tools are refused (`TOOL_LIST_TOO_LARGE`, `maxToolsPerList`); review is linear in the list size.
  - Every response carrying `result.tools` is reviewed; only one that answers exactly one pending `tools/list` of its session may pin. Ids match like clients match them (`"5"` answers `5`). Other lists are reviewed with pinning off (`TOOL_LIST_UNMATCHED`), and ambiguous duplicate ids fail closed. A missing, empty or non-string `nextCursor` ends the list.
  - `http-proxy` keeps pending ids, the first-use window and warn-mode approvals per `Mcp-Session-Id`; pins and refusals are shared.
  - `EXFIL_URL` also catches the `https:\\host`, `https:/\host`, `https:/host` and `https:host` spellings that WHATWG URL accepts.
  - `defaultServerId()` requires the lockfile salt (no unsalted ids). A `maxToolsPerList` that is not an integer >= 1, passed to `createToolPinGuard()`, falls back to 1,000. The docs explain why a committed lockfile should not hold URL-derived ids.
  - `mcp-guard lock` escapes control characters in the names it prints.
  - A failed lockfile write refuses the tools instead of trusting them.
  - First use also ends on a repeated cursor, `list_changed`, 20 pages or 60 s.
  - Conflicting duplicate names and non-string call names are refused.
  - `CROSS_TOOL_REFERENCE` is report-only and skips ordinary "call X first" / "use X instead" notes; `EXFIL_URL` ignores local and private URLs, and finds capture URLs glued to or nested in other URLs, trailing-dot hosts and long URLs.
  - Exports: `createToolPinGuard` (with `forSession()`), `hashToolDefinition`, `scanToolDescription`, `loadLockfile`, `defaultServerId`, `ensureLockfileSalt`.
- **http-proxy no longer prints its upstream URL path (`src/http-proxy.mjs`):** the startup line, `/_mcp-guard/health` and the invalid-URL error show the origin only, since a path or query can carry an API key.

## [1.2.0] - 2026-12-30

Launch-readiness release: consent-safe `setup`, file-safe `wrap`, DNS-rebinding protection for `ui` and `http-proxy`, JSONC configs and complete client discovery, and outbound secrets blocked instead of silently rewritten (#60–#64).

### Security
- **A deeply nested frame could end the session (`src/limits.mjs`, `src/proxy.mjs`, `src/redact.mjs`, `src/injection.mjs`, `src/pseudonymize.mjs`, `src/jsonc.mjs`):** a message nested about 20,000 levels deep, from the agent or from a server, overflowed the stack in the recursive redaction walk and the stdio proxy exited. Frames are now measured in one linear pass before parsing, and anything deeper than `DEFAULT_MAX_FRAME_DEPTH` (256) is refused, never walked. The sender of a request gets JSON-RPC error `-32005` with the same id (agent requests answered to the agent, server requests to the server, a server response turned into an error response for the agent, and an agent's answer to a server request turned into an error for the server, over stdio and HTTP), notifications are dropped, and a stderr `action=too_deep` line (both proxies, every transport) and a `blocked` audit entry are written. Refusing reads only the envelope ids with a linear scan; it never parses the over-deep frame. `inspectFrame()` no longer throws: if inspection fails for any other reason the frame is refused the same way (`inspect_failed`). The walks themselves throw a typed `FRAME_TOO_DEEP` error past the limit; `mcp-guard scan` turns that into exit code 2 and the UI playground into a 400. The placeholder check no longer stops silently at depth 64, so a deeply nested placeholder is caught.
- **`wrap --apply` / `unwrap --apply` made protected configs world-readable (`src/wrap.mjs`):** the atomic temp-file-and-rename write created the new file with the default umask, so a `chmod 600` config, often holding API keys in `env`, came back `644`. The temp file and the `.bak` backup now get the original's permission bits (set with `fchmod`, so the umask cannot widen them) and, where the OS allows, its owner.
- **`mcp-guard ui` and `mcp-guard http-proxy` answered DNS-rebinding and cross-origin requests (`src/origin-guard.mjs`, `src/ui.mjs`, `src/http-proxy.mjs`):** `curl -H 'Host: evil.example:8788' http://127.0.0.1:8788/api/doctor` returned 200 with local config paths, cross-origin POSTs to the dashboard API were accepted, and the HTTP proxy lacked the `Origin` validation the MCP Streamable HTTP transport requires. Both servers now refuse (`403`) a `Host` that is not a loopback name (with the bound port on loopback binds), and the proxy refuses any present `Origin` other than its own or one listed with `--allow-origin` (other local pages such as `http://localhost:3000` are refused too; MCP Inspector in browser mode needs `--allow-origin http://localhost:6274`). The proxy also no longer forwards the client's `Cookie` header upstream unless `--forward-cookies` is passed. The dashboard API accepts only same-origin or no-`Origin` requests, rejects `Sec-Fetch-Site: cross-site`, and requires `Content-Type: application/json` on POST. Refused requests never reach the upstream.

### Changed
- **Outbound tool calls carrying secrets are now blocked instead of silently rewritten (`src/proxy.mjs`, `src/http-proxy.mjs`):** before, `write_file {content: "OPENAI_API_KEY=sk-proj-…"}` through a filesystem server "succeeded" but the file on disk got `[REDACTED:OPENAI_API_KEY]`. Now an outbound `tools/call` whose arguments contain a detected secret, or an mcp-guard `[REDACTED:…]` placeholder the agent copied from a redacted result, is answered with JSON-RPC error `-32004` naming the rules and JSON paths (never the secret) and is not sent upstream. `tools.allowSecretFields` still exempts fields. The old behaviour is opt-in with `--rewrite-outbound-secrets` or the policy key `redaction.rewriteOutboundSecrets: true`. Inbound redaction is unchanged; other outbound messages and opt-in outbound PII are still redacted in place.
- **`wrap` and `setup` give filesystem/git/code servers `--default-no-pii` (`src/wrap.mjs`, `src/setup.mjs`, `src/proxy-core.mjs`):** `@modelcontextprotocol/server-filesystem`, `@modelcontextprotocol/server-git`, `mcp-server-git` / `mcp_server_git`, `mcp-server-filesystem`, `desktop-commander` and `@cyanheads/git-mcp-server` no longer get PII placeholders in file contents (secrets are still redacted). It is a low-priority default: an explicit `--no-pii`, then the policy's `redaction.redactPii`, then any explicit pseudonymize/re-hydrate choice win over it. It applies only when no PII flag was chosen; both commands print a note naming the servers, and `--keep-pii` (`wrap` and `setup`) turns it off. README has a new "What redaction changes" note.
- **Outbound checks treat the method name case-insensitively (`src/proxy.mjs`):** `TOOLS/CALL` no longer skips `tools.deny` or the secret block.
- **Documentation example credentials pass outbound (`src/proxy.mjs`):** AWS's published example key pair (`AKIAIOSFODNN7EXAMPLE`, `wJalrXUtnFEMI/…EXAMPLEKEY`, `je7MtGbClwBF/…EXAMPLEKEY`) and jwt.io's sample token are neither blocked nor rewritten in agent→MCP traffic (exact matches only; inbound redaction is unchanged). The `-32004` error now carries a ready-to-paste `tools.allowSecretFields` snippet for the matched fields (`error.data.allowSecretFields`), and never echoes a tool name that is itself a secret. Audit log entries and stderr lines also record such a tool or method name secret-scrubbed (`[REDACTED:<RULE>]`), keeping the "no raw secrets in the audit log" guarantee.

### Added
- **`mcp-guard setup --yes` (`-y`):** non-interactive setup that applies the wrap with safe defaults (no allowlisted domains, no starter policy) and `.bak` backups. `runSetupWizard()` accepts `assumeYes` and `interactive` options.
- **`--allow-host` (`ui`, `http-proxy`), `--allow-origin` and `--forward-cookies` (`http-proxy`):** extra host names (any port), exact browser origins to accept, and opting back into cookie forwarding; also `allowedHosts` / `allowedOrigins` / `forwardCookies` options on `startUiServer()` / `startHttpProxy()`.
- **`wrap --force` / `unwrap --force`:** rewrite a commented config without its comments when they cannot be kept. `applyMcpConfigTransform()` results carry `hasComments` and `commentsPreserved`; `runSetupWizard()` results carry `failedFiles`.
- **`--rewrite-outbound-secrets`** (`proxy`, `http-proxy`, `wrap`), **`--default-no-pii`** (`proxy`, `http-proxy`; written by `wrap`), **`--keep-pii`** (`wrap`, `setup`), `formatCodeServerNote()`, the `defaultRedactPii` inspect option, policy key **`redaction.rewriteOutboundSecrets`**, `inspectFrame` action `secret_blocked` (audited as `blocked`), and `wrapMcpConfig()` option `codeServerNoPii` / result `noPiiDefaulted`.

### Fixed
- **`mcp-guard setup` could change MCP configs without consent (`src/setup.mjs`):** at end of input the prompter returned an empty answer that the `[Y/n]` apply prompt took as "yes", so `mcp-guard setup </dev/null` and `printf '\nn\n' | mcp-guard setup` wrapped every detected config and printed "All set!". Now setup refuses to run when stdin is not a terminal (exit code 2, nothing written) unless `--yes` is passed; end of input at any prompt counts as No; and the closing message says "No changes were made" whenever nothing was written.
- **`wrap --apply` / `unwrap --apply` replaced a symlinked config with a regular file (`src/wrap.mjs`):** the symlink is now resolved with `realpathSync` and the real file is updated in place, so dotfile-managed configs stay linked. The `.bak` is created exclusively from the exact bytes that were parsed, and a dangling `.bak` symlink is skipped (a fresh timestamped name is used). The real path written is printed, and a symlinked config whose target is outside the project (for project configs) or the user's home is refused unless `--follow-links` is passed, so a cloned repository cannot make `wrap` rewrite a file elsewhere. A symlinked parent folder (`.cursor -> /elsewhere`) is checked the same way as a symlinked file, even when the path and the allowed folder are written through different links (macOS `/tmp` vs `/private/tmp`).
- **IPv6 bind URLs:** `ui` and `http-proxy` now print `http://[::1]:<port>` instead of an invalid `http://::1:<port>`.
- **`wrap --auto` aborted on a VS Code `.vscode/mcp.json` with comments and skipped every later config (`src/jsonc.mjs`, `src/wrap.mjs`, `bin/mcp-guard.mjs`):** configs are now read as JSONC (`//` and `/* */` comments, trailing commas). Files with comments are written by editing only the changed `command`/`args` values in place, so comments and layout survive; the edited text is re-parsed and must equal the intended config, otherwise the file is left untouched unless `--force` is given. With `--auto`, each file that fails is reported, the remaining files are still processed, and the exit code is `2`.
- **`setup` silently left out configs it could not parse (`src/setup.mjs`):** they are now listed as `SKIPPED` with the reason, and a failure on one file no longer stops the others.
- **Config parse errors could echo file text (`src/jsonc.mjs`, `src/doctor.mjs`, `src/wrap.mjs`):** `JSON.parse` messages quote the text around the error, which in an MCP config can be part of an API key. `doctor`, `setup`, `wrap` and `loadPolicyFile()` (policy files) now report `Invalid JSON at line L, column C` only. Empty-element commas such as `{,}` and `[1,,]` are rejected instead of accepted.
- **A server named `__proto__` vanished on `wrap`/`unwrap` (`src/wrap.mjs`):** server maps are built with own-property definitions, so no name can change an object's prototype.
- **Discovery missed Claude Code's per-project servers and VS Code's user-level config (`src/doctor.mjs`, `src/wrap.mjs`):** `doctor`, `setup` and `wrap --auto` now see `projects["<path>"].mcpServers` in `~/.claude.json` (where `claude mcp add` writes by default) and VS Code's user `mcp.json` (`~/.config/Code/User/`, `~/Library/Application Support/Code/User/`, `%APPDATA%\Code\User\`).

## [1.1.2] - 2026-12-30

### Fixed
- **`bin` path that npm 11 could drop (`package.json`):** npm 11 removes a `bin` entry whose path starts with `./`, which would publish the package without its `mcp-guard` command. The bin path is now `bin/mcp-guard.mjs`, and `npm run check` refuses a `./` or absolute bin path.

## [1.1.1] - 2026-12-16

Public-launch hardening patch addressing all 5 code blockers from the pre-launch audit.

### Security
- **Enforced genuine zero-`'unsafe-inline'` CSP & HTML escaping in `mcp-guard ui` (`src/ui.mjs`):** Split dashboard CSS/JS into `/style.css` and `/app.js` with `Content-Security-Policy: default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'`, HTML-escaped all rendered paths/metadata, reflected actual `--host` binding in the header badge (warning on non-loopback), and bounded `GET /api/audit` file reads to the most recent 10 MiB.
- **Pinned `npx` package version & added `--global` flag in `wrap`/`setup` (`src/wrap.mjs`, `bin/mcp-guard.mjs`):** `wrap` now pins `@4sails/mcp-guard@<version>` by default when writing `npx` entries and supports `--global` to invoke a globally installed `mcp-guard` binary with zero `npx` cold-start overhead.

### Fixed
- **Fixed `mcp-guard ui` Audit Log tab schema mismatch (`src/ui.mjs`):** Updated frontend rendering to read `summary.latencyMs.p50`, `summary.latencyMs.p95`, `r.ruleId`, and `summary.topTools` instead of undefined properties.
- **Prevented `mcp-guard setup` from attaching project-local policies to global MCP configs (`src/setup.mjs`):** Project-scoped `mcp-guard.json` files created during `setup` are now attached only to `scope === "project"` configs, never to global Cursor/Claude/Windsurf configs.
- **Fixed HTTP proxy health endpoint in docs (`docs/http-proxy.md`):** Corrected `/health` to `/_mcp-guard/health` and clarified Homebrew reference formula status in `README.md`.

## [1.1.0] - 2026-12-16

Interactive onboarding, zero-dependency local Web UI, Docker & Homebrew distribution, and structured documentation.

### Added
- **Interactive onboarding wizard (`mcp-guard setup`, `src/setup.mjs`):** Pure Node.js 3-step setup flow supporting interactive TTYs and piped stdin (detects MCP configs, configures allowlisted company email domains & optional starter `mcp-guard.json`, previews secret-masked diffs, and applies atomically with `.bak` backups).
- **Zero-dependency local Web Dashboard (`mcp-guard ui`, `src/ui.mjs`):** Self-contained offline HTML/CSS/JS dashboard bound to `127.0.0.1` by default with strict CSP (`default-src 'none'`), `X-Frame-Options: DENY`, and read-only local APIs for Overview & Doctor, Policy Tester, Live Redaction/Injection Playground, and Audit Log visualization.
- **Docker & Homebrew packaging (`Dockerfile`, `.dockerignore`, `packaging/homebrew/mcp-guard.rb`, `.github/workflows/release.yml`):** Non-root `node:22-alpine` container image with automated GHCR release publishing plus reference Homebrew formula for macOS/Linux.
- **Structured documentation (`docs/` & `README.md`):** Added `docs/getting-started.md`, `docs/policy-guide.md`, `docs/http-proxy.md`, `docs/ci-scanning.md`, and an architecture diagram in `README.md`.

## [1.0.1] - 2026-12-05

Onboarding, accessibility, and v1.0.0 security-audit hardening release.

### Added
- **Zero-config onboarding (`mcp-guard doctor` & `wrap --auto` / `unwrap --auto`) (`src/doctor.mjs`, `bin/mcp-guard.mjs`):**
  - Added `discoverMcpConfigs()`, `runDoctor()`, and `formatDoctorReport()` to automatically discover Cursor, Claude Desktop, Claude Code, VS Code, and Windsurf MCP configs on macOS, Linux, and Windows, report unguarded servers and plaintext `env` keys (without echoing secret values), validate `mcp-guard.json`, and print exact copy-pasteable next commands.
  - Added `--auto` to `mcp-guard wrap` and `mcp-guard unwrap` so users can preview and protect (or revert) all detected stdio MCP servers in one command without looking up config file paths.
  - Added subcommand `--help` / `-h` support, typo suggestions (`Did you mean "doctor"?`), and a 30-second Quickstart-first `README.md` + CLI help layout.

### Security
- **Masked plaintext `env` secrets in `mcp-guard wrap`/`unwrap` diff output (`src/wrap.mjs`):** `applyMcpConfigTransform` now masks plaintext `env` values (preserving `${VAR}` placeholders) and redacts inline secrets in returned diffs while keeping the actual config intact on disk, writes `--apply` updates atomically via temp file + rename, and recognizes Windows `mcp-guard.cmd` shims.
- **Fixed outbound `redactOutboundPii` + `rehydrateOutboundPii` ordering (`src/proxy.mjs`):** Outbound redaction now runs before session token re-hydration so newly introduced raw PII and secrets are always scrubbed even when an earlier session token is re-hydrated in the same request.
- **Evaluated `tools.argConstraints` against re-hydrated outbound arguments (`src/policy.mjs`, `src/proxy.mjs`):** Split tool access (`tools.deny`/`tools.allow`, Phase 1) from argument constraint validation (`tools.argConstraints`, Phase 2 post re-hydration) so constrained PII arguments work accurately with `--pseudonymize-pii --rehydrate-outbound-pii` without ever exposing raw values in deny errors.
- **Per-session HTTP PII vault & pending-call isolation (`src/http-proxy.mjs`, `src/proxy-core.mjs`):** Partitioned `http-proxy` PII pseudonymizers and `pendingCalls` by `Mcp-Session-Id` with bounded LRU + TTL eviction (clearing on `DELETE`), preventing cross-session PII re-hydration leaks and concurrent audit ID collisions.
- **Blocked HTTP 3xx SSRF redirects (`src/http-proxy.mjs`):** Switched all upstream `fetch` calls to `redirect: "manual"` so compromised upstreams cannot pivot to internal/metadata endpoints.
- **Hardened `createFrameParser` `Content-Length` framing (`src/proxy.mjs`):** Enforced `MAX_HEADER_BYTES` on single-chunk headers, supported `Content-Type:` preceding `Content-Length:`, and emitted `TRUNCATED_FRAME` instead of forwarding truncated EOF bytes.
- **Hardened Windows `resolveSpawnSpec` (`src/proxy.mjs`):** Rejected `\r`/`\n`/`\0` control characters on all platforms, resolved Windows `npx`/`npm` directly to their bundled `.js` CLI under `process.execPath` (`shell: false`), and rejected `"`/`%` on `.cmd`/`.bat` fallback shims to prevent `cmd.exe` argument injection.

### Fixed
- **Strict CLI flag validation, repeatable flags, `scan --policy` & TypeScript cleanup (`bin/mcp-guard.mjs`, `src/index.d.ts`):** Rejected unknown flags, mutually exclusive flag pairs, missing flag values, and malformed integer arguments with exit code 2; supported repeatable `--allow-domain` and `--server` flags; wired `--policy <mcp-guard.json>` into `mcp-guard scan`; synced `--help` output; and removed unused `rehydrateOutboundPii` from `RedactTextOptions` and `GuardMcpOptions` in `src/index.d.ts`.
- **Scoped `github`, `jira`, and `slack` starter policy `argConstraints` (`src/policy.mjs`):** Narrowed preset `argConstraints` patterns from wildcard prefixes (`github_*`, `jira_*`, `slack_*`) to scoped/mutating tools so `*_list_*` and `*_search*` tools work out of the box.
- **HTTP proxy JSON-RPC batch replies, SSE UTF-8 streaming, clean shutdown & `GET`/`DELETE` audit (`src/http-proxy.mjs`, `src/proxy-core.mjs`):** Merged policy-denied replies in mixed JSON-RPC batches (JSON and SSE), switched `createSseParser` to `StringDecoder("utf8")`, closed active SSE/keep-alive connections cleanly in `close()`, inspected/audited non-empty `DELETE` & non-SSE `GET` responses, sanitized `stderr` telemetry control characters, and extracted shared `src/proxy-core.mjs`.
- **Closed `$schema`/`$id`/`$ref` redaction bypass (`src/redact.mjs`):** Restricted metadata key preservation to verified safe JSON Schema URI/pointer shapes so secrets smuggled under `$ref`/`$id`/`$schema` are always redacted.
- **Hardened `compileSafeRegex` ReDoS guard (`src/redact.mjs`):** Replaced single-regex heuristic with a parenthesis-depth scanner rejecting nested repeating quantifiers (`((a+))+`, `(a+){1,50}`) and backreferences, expanded adversarial probes, and validated programmatic `RegExp` inputs.
- **Fixed Base64-padded `BEARER_TOKEN` / `ATLASSIAN_API_TOKEN` matching & added `HTTP_BASIC_AUTH_URI` (`src/redact.mjs`).**
- **Scanned object keys for prompt injection & hardened `__proto__` / prototype keys (`src/injection.mjs`, `src/pseudonymize.mjs`, `src/audit.mjs`).**

## [1.0.0] - 2026-12-04

First stable **`v1.0.0`** release under Semantic Versioning 2.0.0, freezing all 43 TypeScript-verified exports in `src/index.d.ts`, the CLI interface, and `mcp-guard.schema.json`.

### Added
- **Opt-in outbound PII re-hydration (`src/pseudonymize.mjs`, `src/proxy.mjs`, `src/http-proxy.mjs`, `src/policy.mjs`, `bin/mcp-guard.mjs`):** Added `rehydrateText()` / `rehydratePayload()` on `createPiiPseudonymizer()`, `--rehydrate-outbound-pii` CLI flag, and `redaction.rehydrateOutboundPii` (`boolean | string[]` per-tool globs in `mcp-guard.json` & `mcp-guard.schema.json`) enabling read+write agent workflows without exposing raw PII to the LLM while keeping secrets strictly one-way redacted.
- **`mcp-guard init`, `mcp-guard.schema.json` & `mcp-guard policy test` (`src/policy.mjs`, `bin/mcp-guard.mjs`, `mcp-guard.schema.json`):** Packaged JSON Schema Draft 2020-12 (`mcp-guard.schema.json`) with `$schema` support in `validatePolicy`, added `POLICY_PRESETS` & `generateStarterPolicy()` (`default`, `github`, `jira`, `slack`, `strict`), `mcp-guard init [--preset ...] [--force]`, and `mcp-guard policy test <policy.json> <tool> [jsonArgs] [--json]` offline debugger.
- **Real-world MCP compatibility & Windows `npx` support (`src/proxy.mjs`, `src/http-proxy.mjs`, `test/compat.test.mjs`, `scripts/smoke-real-mcp.mjs`):** Added `resolveSpawnSpec()` for safe Windows `.cmd`/`.bat` shim spawning (`npx`, `npm`, `pnpm`, `yarn`, `corepack`), added MCP `2025-03-26` lifecycle, Streamable HTTP OAuth `401`/`WWW-Authenticate`/`Mcp-Session-Id`/`Last-Event-ID`, and live Windows `.cmd` CI compatibility tests, plus `scripts/smoke-real-mcp.mjs` for live verification against `@modelcontextprotocol/server-filesystem`.
- **Custom redaction rules, rule suppression & allowlist patterns (`src/redact.mjs`, `src/policy.mjs`):** Added `compileSafeRegex()` (syntax, flag, nested-quantifier, and adversarial ReDoS probe guard), `redaction.disabledRules` (validated against built-in rule IDs), `redaction.customRules` (always one-way `[REDACTED:<ID>]`), and `redaction.allowPatterns` across `redactText`, `redactPayload`, `guardMcpResponse`, `mcp-guard.json`, stdio proxy, and HTTP/SSE proxy.
- **Automated npm OIDC provenance release workflow (`.github/workflows/release.yml`):** Tag-triggered (`v*.*.*`) GitHub Actions workflow verifying `tag === v<package.json.version>`, running `npm run check && npm test && npm run demo`, and publishing with `npm publish --provenance --access public` via npm OIDC Trusted Publishing (zero long-lived npm secrets), documented in `CONTRIBUTING.md` and `SECURITY.md`.

### Fixed
- **Streamable HTTP OAuth 2.1 compatibility (`src/http-proxy.mjs`):** Preserved exact HTTP status codes on empty-body non-2xx responses (such as `401 Unauthorized` + `WWW-Authenticate` discovery challenges, previously rewritten to `204`) and routed RFC 9728 `/.well-known/*` OAuth discovery requests to the upstream origin root instead of nesting under the upstream MCP path.

## [0.4.1] - 2026-11-27

### Documentation
- Switched `README.md` Quickstart, `mcp.json`, CLI, and Programmatic API examples to the published `@4sails/mcp-guard` npm package (`npx -y @4sails/mcp-guard`).
- Added an explicit **Threat Model & Non-Goals** section to `README.md` and added the `v1.0.0` production-readiness roadmap (`#24`–`#29`) to `ROADMAP.md`.

## [0.4.0] - 2026-11-27

### Added
- **Session-scoped deterministic PII pseudonymization & broader PII (`src/pseudonymize.mjs`, `src/redact.mjs`):** Added `createPiiPseudonymizer()`, `PII_PSEUDONYM_PREFIX`, `--pseudonymize-pii` (CLI `proxy`, `http-proxy`, `scan`, `wrap`), and `redaction.pseudonymizePii` policy support mapping PII consistently per session (`[EMAIL_1]`, `[EMAIL_2]`, `[PHONE_1]`, `[CARD_1]`, `[SSN_1]`, `[IBAN_1]`) while keeping all secrets strictly one-way redacted (`[REDACTED:...]`). Added Luhn-validated `CREDIT_CARD` (`isValidLuhn`), SSA-validated `US_SSN`, and ISO 13616 MOD-97 `IBAN` (`isValidIban`) detectors verified with `0/350` false positives on the Apache Kafka corpus and `<50 ms` on 50 KB ReDoS inputs.
- **`mcp-guard wrap` / `unwrap` auto-installer (`src/wrap.mjs`, `bin/mcp-guard.mjs`):** Added idempotent `wrapMcpConfig`, `unwrapMcpConfig`, `isWrappedServer`, `formatJsonDiff`, and `applyMcpConfigTransform` supporting Cursor, Claude Desktop, Claude Code (`.mcp.json`), and VS Code (`servers`), defaulting to `--dry-run` diff preview, creating `.bak` backups on `--apply`, and supporting `--local` and `--server` filtering.
- **Streamable HTTP / SSE MCP transport proxy (`src/http-proxy.mjs`, `bin/mcp-guard.mjs`):** Added `mcp-guard http-proxy --upstream https://... --port 8787` (`startHttpProxy`, `createSseParser`, `encodeSseEvent`) built with zero-dep `node:http` and `fetch`, binding to `127.0.0.1` by default, supporting JSON `POST`, Streamable HTTP & legacy `GET` SSE streaming, `DELETE` session termination, `/_mcp-guard/health`, `413` body-size enforcement, and reusing the full `mcp-guard.json` policy, redaction, taint/blocking, and JSONL `--audit-log` core.

## [0.3.0] - 2026-11-27

### Added
- **Declarative `mcp-guard.json` policy engine (`src/policy.mjs`, `src/proxy.mjs`, `bin/mcp-guard.mjs`):** Added `--policy <mcp-guard.json>` (or `MCP_GUARD_POLICY`) with strict fail-closed schema validation, linear-time `matchGlob`, `tools.allow` / `tools.deny` globs, fail-closed `tools.argConstraints` (supporting exact values, globs, and nested dot paths), per-tool secret field allowlists (`tools.allowSecretFields` via `redactPayload` `skipPaths`), JSON-RPC `-32002` pre-execution blocking, and portable shared ACL vectors (`test/fixtures/acl-vectors.json`).
- **Structured JSONL audit logging (`src/audit.mjs`, `src/proxy.mjs`, `bin/mcp-guard.mjs`):** Added `--audit-log <path.jsonl>` emitting append-only `{ ts, dir, method, tool, action, rules, secretHashes, latencyMs }` records (owner-only `0600` permissions on POSIX, one-way `sha256:` secret fingerprints via `hashSecret()`, never raw secrets/previews/snippets, and automatic `tools/call` request→response tool correlation) plus `mcp-guard audit <logfile|-> [--json]` terminal/JSON summary CLI.

### Security
- **Bounded frame parser (`src/proxy.mjs`):** Added `DEFAULT_MAX_FRAME_BYTES` (`16 MiB`, configurable via `maxFrameBytes`) to `createFrameParser` so runaway NDJSON lines without newlines or oversized `Content-Length` headers are discarded in O(1) memory instead of causing unbounded buffering.
- **CI-safe `scan` output (`bin/mcp-guard.mjs`):** `mcp-guard scan` now omits secret `preview` substrings by default (emitting `sha256:` hashes only) so public CI logs never leak partial credentials; pass `--show-previews` for local debugging.

## [0.2.0] - 2026-11-26

### Added
- **Expanded secret & AI-provider detection (`src/redact.mjs`):** Added `AWS_SECRET_ACCESS_KEY`, `ATLASSIAN_API_TOKEN`, `GITLAB_PAT`, `GCP_API_KEY`, `GEMINI_API_KEY`, `MISTRAL_API_KEY`, `OPENROUTER_API_KEY`, `GROQ_API_KEY`, `HUGGINGFACE_TOKEN`, `PERPLEXITY_API_KEY`, `XAI_API_KEY`, `NPM_TOKEN`, `PYPI_TOKEN`, encrypted & truncated PEM private key blocks, and context-anchored Shannon entropy detection (`HIGH_ENTROPY_SECRET`, `shannonEntropy()`).
- **Bidirectional stdio MCP proxy (`src/proxy.mjs`):** Full inspection of both `agent → MCP` (`stdin`) and `MCP → agent` (`stdout`), dual NDJSON + `Content-Length` framing with UTF-8 byte-length recalculation, JSON-RPC batch support, and mock-server E2E test suite (`test/proxy.test.mjs`).
- **Opt-in outbound PII redaction (`--redact-outbound-pii`):** Outbound `agent → MCP` always scrubs secrets while preserving legitimate PII query arguments (such as Jira `assignee` emails) unless `--redact-outbound-pii` is explicitly enabled.
- **Prompt-injection tripwire & taint-by-default (`src/injection.mjs`, `src/proxy.mjs`):** Made non-destructive taint quarantine (`taintUntrusted: true`) the default proxy behavior (`--no-taint` to opt out), required `critical` severity or `--block-min-rules 2` distinct rules before `--block-injections` replaces/drops a message, added `AI_READER_DIRECTIVE` (`Note to AI assistants...`), `UNICODE_TAG_SMUGGLING`, `LLM_CONTROL_TOKEN`, role-turn credential-upload detection, NFKC/zero-width normalization (`normalizeForInjectionScan`), and `--injection-threshold <low|medium|high|critical>`.
- **Scored Apache Kafka benchmark corpus (`scripts/benchmark.mjs`, `test/corpus.test.mjs`):** Added 350 public Apache Kafka JIRA issues & `dev@kafka.apache.org` emails (`scripts/fetch-kafka-corpus.mjs`), 8 benign engineering probes, 24 planted synthetic secrets, and 26 labelled attacks enforced as a CI regression gate (`0/350` benign FPs, `24/24` secret catch, `20/26` tripwire catch / `23.1%` documented miss rate, `0.34 ms` p99 locally).
- **CLI & TypeScript DX:** Added `src/index.d.ts`, dynamic `-v`/`--version` from `package.json`, `--flag=value` parsing, `scan -` (stdin), automatic JSONL detection (`--jsonl`), `--no-pii` on `scan`, and clean exit-code-2 errors.
- **Contributor guardrails & CI:** Added zero-dep `npm run check` (`scripts/check.mjs`), ReDoS adversarial latency tests (`test/redos.test.mjs`), TypeScript validation (`test/types.check.ts`), cross-OS GitHub Actions CI, `SECURITY.md`, `CONTRIBUTING.md`, and `CODE_OF_CONDUCT.md`.

### Fixed
- Fixed `OPENAI_API_KEY` shadowing `ANTHROPIC_API_KEY` and `OPENROUTER_API_KEY`.
- Fixed `PHONE_NUMBER` corrupting IPv4 addresses (`192.168.100.1`), git diff lines, semantic/calendar versions (`v2025.104.2026`), and ticket IDs.
- Fixed `DATABASE_URI_CREDENTIALS` missing password-only URIs (`redis://:pass@host`) and consuming trailing backslashes in escaped JSON.
- Fixed `PRIVATE_KEY_BLOCK` quadratic backtracking on repeated `BEGIN` headers without `END`.
- Fixed `redactPayload` to redact object keys with collision disambiguation, preserve JSON-RPC 2.0 envelopes and JSON Schema refs, enforce case-insensitive `allowEmailDomains`, guard circular references with a `WeakSet`, and reuse precompiled regexes.
- Fixed `guardMcpResponse` to **fail closed** (`sanitized: null`, `report.safe: false`) when `callerScopes` is passed against a payload without a `.facts` array.
- Fixed `src/proxy.mjs` stdout drain race condition, fail-open unparseable fallback, JSON-RPC blocking semantics (stripping raw attacker snippets from `error.data`, dropping injected notifications, replying `-32001` to injected server-to-client requests), and `ENOENT`/`EPIPE`/`SIGINT`/`SIGTERM` handling.
- Removed noisy prompt-injection false positives (`act as`, `bash ... .env`, `send ... token`) that broke normal engineering tickets.

## [0.1.0] - 2026-11-26

### Added
- Initial MIT release with deterministic secret/PII redaction (`src/redact.mjs`), fail-closed citation-scope ACL filtering (`src/acl.mjs`), indirect prompt-injection detection (`src/injection.mjs`), stdio proxy (`src/proxy.mjs`), and CLI (`demo`, `scan`, `proxy`).
