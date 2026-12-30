# Getting Started with `@4sails/mcp-guard`

Protect your Model Context Protocol (MCP) servers in under a minute — zero npm dependencies, Node.js 20+ only.

## 1. Fastest Path: Interactive Setup Wizard

Run the 3-step wizard directly with `npx` (nothing to install):

```bash
npx -y @4sails/mcp-guard setup
```

It will:
1. Scan your machine for Cursor, Claude Desktop, Claude Code, VS Code, and Windsurf MCP configs.
2. Ask for your company email domain (so your own team's emails stay readable while external client PII is redacted) and optionally generate a starter `mcp-guard.json`.
3. Show a secret-masked diff preview and ask confirmation before updating configs (creating `.bak` backups automatically).

## 2. Non-Interactive One-Command Onboarding

Prefer non-interactive commands?

```bash
# Inspect environment, unguarded servers, and plaintext env warnings (values never echoed)
npx -y @4sails/mcp-guard doctor

# Preview wrapping all detected stdio MCP servers
npx -y @4sails/mcp-guard wrap --auto --dry-run --allow-domain yourcompany.com

# Apply atomically (creates .bak backups)
npx -y @4sails/mcp-guard wrap --auto --apply --allow-domain yourcompany.com

# Undo cleanly at any time
npx -y @4sails/mcp-guard unwrap --auto --apply
```

## 3. Local Web Dashboard (`mcp-guard ui`)

Inspect discovered MCP servers, dry-run `mcp-guard.json` policies, test redaction/prompt-injection rules live, and visualize JSONL audit logs in your browser (bound to `127.0.0.1` only, 100% offline):

```bash
npx -y @4sails/mcp-guard ui --port 8788
# Optional: preload your policy and audit log
npx -y @4sails/mcp-guard ui --policy ./mcp-guard.json --audit-log ./mcp-audit.jsonl
```

## 4. Install Options

| Method | Command |
| --- | --- |
| **Zero-install (`npx`)** | `npx -y @4sails/mcp-guard doctor` |
| **Global npm CLI (zero `npx` cold-start overhead)** | `npm install -g @4sails/mcp-guard` → `mcp-guard wrap --auto --global --apply` |
| **Node.js / TypeScript SDK** | `npm install @4sails/mcp-guard` |
| **Docker (remote HTTP/SSE proxy & CI)** | `docker build -t mcp-guard . && docker run --rm mcp-guard demo` |

> Tip: `mcp-guard wrap` pins `@4sails/mcp-guard@<version>` by default when using `npx`; use `--global` after `npm install -g @4sails/mcp-guard` to avoid `npx` startup latency on every MCP server boot. A reference Homebrew formula lives in [`packaging/homebrew/README.md`](../packaging/homebrew/README.md).

## 5. Client-Specific Config Paths

`mcp-guard doctor`, `setup` and `wrap --auto` check these locations automatically:

| Client | Scope | Path |
| --- | --- | --- |
| **Cursor** | Project / Global | `.cursor/mcp.json`, `~/.cursor/mcp.json` |
| **Claude Code** | Project / Global | `.mcp.json`, `~/.claude.json`: both the top-level `mcpServers` (user scope) and every `projects["<path>"].mcpServers` (local scope, where `claude mcp add` writes by default) |
| **Claude Desktop** | Global | macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`<br>Windows: `%APPDATA%\Claude\claude_desktop_config.json`<br>Linux: `~/.config/Claude/claude_desktop_config.json` |
| **VS Code** | Project / Global | `.vscode/mcp.json`; user-level: macOS `~/Library/Application Support/Code/User/mcp.json`, Windows `%APPDATA%\Code\User\mcp.json`, Linux `~/.config/Code/User/mcp.json` (top-level `"servers"`) |
| **Windsurf** | Global | `~/.codeium/windsurf/mcp_config.json` |

Configs are read as JSONC, so `//` and `/* */` comments and trailing commas (which VS Code allows)
are fine. When `wrap`/`unwrap` change a file that has comments, only the affected `command` and
`args` values are rewritten in place: `wrap` adds its items in front of your original `args`
(comments between them stay), and `unwrap` removes only the items mcp-guard added. If any comment
would be lost, the file is left untouched with an error saying how many; `--force` writes it
anyway (the `.bak` keeps the original). Syntax errors are reported as line and column only,
never with surrounding file text, because that text may contain a secret. With `--auto`, a file that cannot be read or written is reported and
skipped, the other files are still processed, and the exit code is `2`.

Claude Code rewrites `~/.claude.json` while it runs, so quit Claude Code before wrapping or
unwrapping that file.

## Next Steps

- Write tool/argument firewall rules: [Policy Guide](./policy-guide.md)
- Protect remote HTTP/SSE MCP servers: [HTTP/SSE Proxy Guide](./http-proxy.md)
- Run secret/PII/injection checks in CI: [CI Scanning Guide](./ci-scanning.md)
