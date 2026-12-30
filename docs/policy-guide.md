# Declarative `mcp-guard.json` Policy Guide

`mcp-guard.json` lets you enforce **pre-execution** tool allowlists, deny lists, argument constraints, custom secret rules, and per-tool PII re-hydration across both stdio (`proxy`) and Streamable HTTP/SSE (`http-proxy`).

## 1. Scaffold a Starter Policy

```bash
# Presets: default, github, jira, slack, strict
npx -y @4sails/mcp-guard init --preset github
```

Generated files reference `mcp-guard.schema.json` (Draft 2020-12) for inline autocomplete and validation in VS Code / Cursor.

## 2. Full Example Policy

```json
{
  "$schema": "./node_modules/@4sails/mcp-guard/mcp-guard.schema.json",
  "tools": {
    "allow": ["github_get_*", "github_list_*", "github_search_*", "github_create_issue", "vault_write_secret"],
    "deny": ["*_delete*", "*_destroy*", "github_merge_*"],
    "argConstraints": {
      "github_get_*": { "repo": ["your-org/*"] },
      "github_create_*": { "repo": ["your-org/*"] }
    },
    "allowSecretFields": {
      "vault_write_secret": ["value"]
    }
  },
  "redaction": {
    "redactPii": true,
    "redactOutboundPii": false,
    "pseudonymizePii": true,
    "rehydrateOutboundPii": ["github_create_*"],
    "allowEmailDomains": ["yourcompany.com"],
    "disabledRules": ["PHONE_NUMBER"],
    "customRules": [
      {
        "id": "ACME_INTERNAL_TOKEN",
        "pattern": "acme_tok_[a-z0-9]{16,32}",
        "severity": "critical"
      }
    ],
    "allowPatterns": ["^support-bot@client\\.example$"]
  },
  "injection": {
    "taintUntrusted": true,
    "blockInjections": false,
    "blockMinRules": 2,
    "threshold": "medium"
  }
}
```

## 3. Precedence & Safety Guarantees

1. **`tools.deny` always wins** over `tools.allow` (evaluated before any redaction or PII re-hydration).
2. **`tools.allow`** defaults to deny-anything-else when non-empty.
3. **`tools.argConstraints`** fails closed on missing or mismatched arguments and evaluates against **re-hydrated outbound arguments** without ever leaking raw PII in `-32002` deny messages.
4. **`redaction.customRules`** are validated at load time with `compileSafeRegex()` to reject nested quantifiers, backreferences, and ReDoS patterns. Custom rules are always one-way redacted (`[REDACTED:<ID>]`).
5. **`redaction.rehydrateOutboundPii`** restores only previously issued session PII tokens (like `[EMAIL_1]`) for permitted tools, while newly introduced raw PII (when `redactOutboundPii: true`) and all secrets are always scrubbed first.
6. **Outbound secrets block the call by default.** A `tools/call` whose arguments contain a detected secret (built-in or `customRules`), or an mcp-guard `[REDACTED:...]` placeholder copied from an earlier result, is answered with JSON-RPC error `-32004` and never sent, because a rewritten argument would silently corrupt whatever the tool writes. Fields listed in **`tools.allowSecretFields`** for that tool are exempt (a secret elsewhere in the same call still blocks it). **`redaction.rewriteOutboundSecrets: true`** (CLI `--rewrite-outbound-secrets`) restores the older behaviour of sending the call with secrets replaced by placeholders. PII in outbound arguments is only touched when `redactOutboundPii` is on, and is then rewritten, not blocked.
7. **Obfuscated secrets count too (`redaction.detectObfuscation`, default `true`).** Secrets hidden by base64, base64url, hex, `\x` or percent encoding (up to two layers), by reversal, spacing, zero-width characters, Unicode lookalikes or full-width forms, or split across adjacent string fields are redacted inbound and block outbound calls like plain ones; findings carry `obfuscation` (for example `"base64"` or `"split"`). Set it to `false` only to rule out a false positive. See [Obfuscation Detection](./obfuscation.md).

## 4. Test Rules Offline Before Deploying

```bash
npx -y @4sails/mcp-guard policy test ./mcp-guard.json github_get_issue '{"repo":"your-org/app"}'
# Exits 0 (ALLOW)

npx -y @4sails/mcp-guard policy test ./mcp-guard.json github_delete_repo '{"repo":"your-org/app"}' --json
# Exits 1 (DENY, ruleId: POLICY_TOOL_DENIED)
```

You can also test policies visually in the **Policy Tester** tab of `npx -y @4sails/mcp-guard ui --policy ./mcp-guard.json`.
