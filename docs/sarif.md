# SARIF Output & GitHub Code Scanning

`mcp-guard scan --format sarif` prints a [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) log, the format GitHub code scanning, Azure DevOps, GitLab and most security dashboards read. Each secret, PII value, prompt-injection alert or ACL refusal becomes one result that points at the file, line and column where it was found.

```bash
# One file
npx -y @4sails/mcp-guard scan ./fixtures/mcp-export.json --format sarif > mcp-guard.sarif

# Several files (JSON or JSONL) in one SARIF run
npx -y @4sails/mcp-guard scan fixtures/*.json logs/transcript.jsonl \
  --policy ./mcp-guard.json --format sarif > mcp-guard.sarif
```

All `scan` options (`--policy`, `--allow-domain`, `--no-pii`, `--injection-threshold`, `--taint-untrusted`, `--scopes`, `--jsonl`) work the same way. Exit codes do not change: `0` clean, `1` findings, `2` usage or parse error. Without `--format`, or with `--format json`, `scan` prints the JSON report as before, and it still takes one file.

## What the SARIF log contains

| SARIF field | Value |
|---|---|
| `tool.driver` | `name: "mcp-guard"`, `version` / `semanticVersion` (the installed version), and a rule entry for every built-in rule plus your `redaction.customRules` |
| rule `id` | The mcp-guard rule id, such as `STRIPE_SECRET_KEY`, `EMAIL_ADDRESS`, `OVERRIDE_INSTRUCTIONS`, `ACL_UNSUPPORTED_PAYLOAD` |
| rule `name`, `shortDescription`, `fullDescription`, `help` | What the rule matches and how to fix it (rotate, remove, allowlist) |
| rule `properties.tags` | `security`, the category (`secret`, `pii`, `prompt-injection`, `acl`, `custom`) and a CWE tag |
| `level` and `properties["security-severity"]` | From the rule severity, see below |
| `locations[0].physicalLocation` | The file (relative to the working directory, resolved against `%SRCROOT%`) and the line and column where the JSON value holding the finding starts |
| `locations[0].logicalLocations[0]` | The JSON path, such as `facts[0].statement` |
| `partialFingerprints` | Stable identifiers, see below |

| mcp-guard severity | SARIF `level` | GitHub `security-severity` |
|---|---|---|
| `critical` | `error` | `9.5` (Critical) |
| `high` | `error` | `8.0` (High) |
| `medium` | `warning` | `5.5` (Medium) |
| `low` | `note` | `3.0` (Low) |

Columns count UTF-16 code units (`columnKind: "utf16CodeUnits"`). A finding in an object key, or under a key that was itself redacted, points at the object that holds the key. For JSONL, each record keeps its own line number. For `-` (stdin) the artifact URI is `stdin`, which GitHub cannot link to a file, so scan files when you upload to code scanning. A file outside the working directory gets an absolute `file://` URI.

## What it never contains

SARIF files are uploaded to third-party services and are often readable by everyone with access to the repository, so the log leaves out:

- the secret or PII value, any part of it, and the redaction preview (`sk_t…321`); `--show-previews` is refused with `--format sarif`;
- the value's SHA-256 fingerprint (`hash` in the JSON report), because a short hash of a low-entropy value such as a phone number can be reversed by trying every candidate;
- the matched prompt-injection text and any source snippet.

## Fingerprints

Each result has two `partialFingerprints`:

- `mcpGuard/v1`: a SHA-256 of the rule id, the file URI, the record line (JSONL; `1` for JSON files), the JSON path, and a counter for repeats of the same rule on the same path. It does not change when the secret is rotated or the file is reformatted, and reveals nothing about the value.
- `primaryLocationLineHash`: the same value. GitHub's `upload-sarif` action normally fills this in by hashing the source line, and in a scanned export that line contains the secret. Setting it here stops the action from reading and hashing those lines.

Because the identity is the JSON path, moving a value to another path, or inserting lines above a record in a JSONL file, shows up in GitHub as one alert closed and one opened.

## GitHub Actions

Code scanning is free on public repositories; private repositories need GitHub Code Security (formerly Advanced Security). The job needs `security-events: write` to upload. Pin the actions to a commit SHA in your own workflows.

```yaml
name: MCP export scan
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  mcp-guard:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # upload SARIF to code scanning
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22

      - name: Scan MCP exports
        id: scan
        # Exit code 1 means findings; keep going so they are uploaded, then fail below.
        continue-on-error: true
        run: |
          npx -y @4sails/mcp-guard@1.2.0 scan fixtures/*.json \
            --policy ./mcp-guard.json --format sarif > mcp-guard.sarif

      - name: Upload to GitHub code scanning
        if: always() && hashFiles('mcp-guard.sarif') != ''
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: mcp-guard.sarif
          category: mcp-guard

      - name: Fail the job on findings
        if: steps.scan.outcome == 'failure'
        run: exit 1
```

Results appear under **Security > Code scanning** and as annotations on the pull request diff. Scan every file in one `mcp-guard` call so the upload holds one run: GitHub can refuse an upload with several runs from the same tool and category.

## Programmatic use

```js
import { readFileSync } from "node:fs";
import { guardMcpResponse, buildSarifLog } from "@4sails/mcp-guard";

const source = readFileSync("fixtures/mcp-export.json", "utf8");
const { report } = guardMcpResponse(JSON.parse(source), { allowEmailDomains: ["yourcompany.com"] });
const log = buildSarifLog([{ report, uri: "fixtures/mcp-export.json", source }], { toolVersion: "1.2.0" });
```

Each entry is `{ report, uri, source, startLine }`: `source` (the JSON text) enables line and column, and `startLine` is where `source` starts in the file (for JSONL records). Pass `customRules` (your `redaction.customRules`) in the options to give custom rule ids their own rule entry.
