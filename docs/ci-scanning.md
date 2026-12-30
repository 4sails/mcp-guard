# CI Scanning & Audit Log Guide

Use `mcp-guard scan` in CI pipelines to catch leaked secrets, external PII, citation-scope ACL violations, and indirect prompt injections in JSON or JSONL exports, and `mcp-guard audit` to summarize proxy audit logs.

## 1. Scanning JSON & JSONL Exports

```bash
# Scan a file with a declarative policy (exits 0 if clean, 1 if findings exist, 2 on error)
npx -y @4sails/mcp-guard scan ./mcp-export.json \
  --policy ./mcp-guard.json \
  --allow-domain yourcompany.com \
  --injection-threshold high

# Pipe JSONL from stdin
cat mcp-transcript.jsonl | npx -y @4sails/mcp-guard scan - --jsonl --taint-untrusted
```

- **GitHub code scanning:** add `--format sarif` to get a SARIF 2.1.0 log for `github/codeql-action/upload-sarif`; see [SARIF Output & GitHub Code Scanning](./sarif.md).
- **CI log safety:** Raw secret previews are omitted by default (only SHA-256 hashes and rule IDs are printed). Pass `--show-previews` only when debugging locally.
- **Exit codes:**
  - `0` — clean (no findings, no injection alerts, ACL passed)
  - `1` — unsafe (findings or alerts detected)
  - `2` — usage/config/parse error (unknown flag, invalid JSON, missing file)

## 2. GitHub Actions Example

```yaml
name: MCP Payload Security Scan
on: [pull_request]

jobs:
  mcp-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - name: Scan MCP fixtures
        run: |
          npx -y @4sails/mcp-guard scan ./fixtures/mcp-sample.json \
            --policy ./mcp-guard.json
```

## 3. Summarizing Proxy Audit Logs

When running `proxy` or `http-proxy` with `--audit-log ./mcp-audit.jsonl`, every event records `{ ts, dir, method, tool, action, rules, secretHashes, latencyMs }` with one-way SHA-256 fingerprints (never raw secrets).

```bash
# Human-readable terminal summary
npx -y @4sails/mcp-guard audit ./mcp-audit.jsonl

# Machine-readable JSON for SIEM / dashboards
npx -y @4sails/mcp-guard audit ./mcp-audit.jsonl --json
```

You can also inspect audit logs visually via `npx -y @4sails/mcp-guard ui --audit-log ./mcp-audit.jsonl`.
