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

### Object keys in JSON paths

Paths are built from object keys, and keys are text from the scanned data, so they are cleaned before they reach `message.text`, `logicalLocations`, `properties.jsonPath` or the fingerprints:

- A key that matched a prompt-injection rule is replaced with `[KEY:<RULE>]`, in that alert's path and in the path of every finding below it. Every path is compared with every such key's path by exact prefix, at any depth and however many `.` or `[` the keys contain. Where the key's own segment starts comes from the same linear scan of the source that gives line and column. If it cannot be traced (no source text, a secret in the same key was redacted first, or the path is longer than the scan indexes), the whole path up to it becomes `[KEY:<RULE>]`.
- Keys that hold a secret (or PII, unless `--no-pii`) are already `[REDACTED:<RULE>]` or a pseudonym. Those placeholders keep their brackets, and only where the report has that key finding at exactly that path.
- Every source key is neutralised:
  - `[`, `]` and `<` become `［`, `］` and `＜`, so key text cannot form a link, cannot be read as one of mcp-guard's placeholders (a key literally named `[KEY:…]` or `[REDACTED:…]`), and cannot fake an escaped character;
  - control and format characters (bidi embeddings, overrides and isolates, zero-width characters, soft hyphen, BOM, Unicode tags, U+FFF9…), every default-ignorable code point (variation selectors, fillers such as U+3164), line and paragraph separators, and lone surrogates are written as `<U+XXXX>`.
  - `](` never appears. Array indices (`[0]`) keep their brackets.
- **Bounded work, fail closed.** The prefix checks cost at most about four times the source size plus one million characters per document; very deep structures with long keys, or very many injection keys of different lengths, can exceed that. Past the budget, a path in a document that has injection keys is written as `[PATH OMITTED]`, and any other path is fully neutralised (all brackets full-width) and truncated. Results with an omitted path are fingerprinted by their line and column, so they don't shift between runs.
- **Flat keys containing `.` are ambiguous.** `{"a.b": {…}}` and `{"a": {"b": …}}` give the same path. Where both exist, the placeholder starts at the earliest possible key start, so it replaces more, never less.

### GitHub limits

GitHub accepts at most 25,000 results per run. Past that, `scan` keeps the most severe 25,000 and adds a run-level notification (`invocations[0].toolExecutionNotifications`, id `MCPG_RESULTS_TRUNCATED`) saying how many were left out. It also prints a warning on stderr and still exits `1`. Rule descriptions are capped at 1,024 characters and tags at 20 per rule. If custom rules push the table past 25,000 rules, only the built-in rules and those with results are kept.

### Known limits

- **Symlinks are followed.** `scan` reads the file a path points to, so a symlink in a scanned repository can make it read a file outside the checkout. Its JSON paths (key names) then appear in the SARIF log, never its values. Scan only paths you trust, or resolve them first.
- **Key-name-only secrets used as keys.** Some secrets are recognised only by a neighbouring key name: a high-entropy string under `api_key`, for example. When such a string is itself an object key, nothing names it, so it is not detected and appears in paths. The JSON report behaves the same way.
- **File names go into artifact URIs unchanged.** A file named after a token puts the token in `artifactLocation.uri`, because GitHub needs the real path to link the result. The name is already in the repository tree; don't name files after credentials.
- **Paths outside the working directory become absolute `file://` URIs**, which show the runner's directory layout. Scan from the repository root with relative paths.
- **Custom rule ids are checked.** `buildSarifLog()` refuses (throws `TypeError`) a custom rule id, or an unknown rule id in a finding, that does not match `/^[A-Z][A-Z0-9_]{1,63}$/`. That is the same pattern the policy loader enforces for `redaction.customRules`, so `scan --policy` is never affected.
- **One bad input stops the whole scan.** An unparseable or over-deep (more than 256 levels) file is a usage error: exit `2`, no SARIF at all, never a partial log. Parse errors give the line and column only, never input text.
- **Long paths are shortened**, to 200 characters in messages and 1,000 in `jsonPath` and logical locations.
- **Upload size is not checked.** GitHub's 10 MB (compressed) upload limit is not enforced; split very large scans with several `category` values.
- **Output must be fully written.** If stdout cannot be written (closed pipe, full disk), `scan` exits `2`, never `0` with no output.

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
