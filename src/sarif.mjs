/**
 * SARIF 2.1.0 output for `mcp-guard scan`, so findings show up in GitHub code scanning and any
 * other SARIF consumer.
 *
 * What goes into the log, and what never does:
 * - Rule metadata (id, name, descriptions, help, level, GitHub `security-severity`, tags) for
 *   every built-in rule, read from the live rule tables so severities cannot drift.
 * - One result per finding with the file URI, the line and column of the JSON value that holds
 *   it (when the source text is given), and the JSON path as a logical location.
 * - Never the secret or PII value, its preview, its SHA-256 fingerprint, or the source line:
 *   SARIF files are uploaded to third-party services and often end up public.
 * - `partialFingerprints` are derived from rule, file, record and JSON path only, so they stay
 *   stable when a secret is rotated or a file is reformatted, and reveal nothing about the value.
 *   `primaryLocationLineHash` is pre-set as well; otherwise github/codeql-action/upload-sarif
 *   computes it by hashing the source line, which here contains the secret.
 *
 * Zero dependencies; the JSON position scan is linear in the input size.
 */
import { createHash } from "node:crypto";
import { SECRET_RULES, PII_RULES } from "./redact.mjs";
import { INJECTION_PATTERNS } from "./injection.mjs";

const SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
const INFORMATION_URI = "https://github.com/4sails/mcp-guard";
const FINGERPRINT_KEY = "mcpGuard/v1";

const LEVEL_BY_SEVERITY = Object.freeze({
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
});

// GitHub buckets security-severity as critical > 9.0, high 7.0-8.9, medium 4.0-6.9, low 0.1-3.9.
const SECURITY_SEVERITY = Object.freeze({
  critical: "9.5",
  high: "8.0",
  medium: "5.5",
  low: "3.0",
});

// GitHub code scanning limits per run (larger uploads are rejected or truncated by GitHub).
const GITHUB_MAX_RESULTS = 25000;
const GITHUB_MAX_RULES = 25000;
const GITHUB_MAX_TAGS = 20;
const GITHUB_MAX_SHORT_DESCRIPTION = 1024;
const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1 };
export const RESULTS_TRUNCATED_ID = "MCPG_RESULTS_TRUNCATED";

const MAX_MESSAGE_PATH_CHARS = 200;
const MAX_LOGICAL_PATH_CHARS = 1000;
// Bounds on the position index (see buildPathTrie): longer paths and anything past the total
// budget still get a result, just located at the nearest indexed ancestor or the record start.
const MAX_INDEXED_PATH_CHARS = 2048;
const MAX_INDEXED_TOTAL_CHARS = 1_000_000;

// [name, label, what it looks like, where to revoke it]
const SECRET_DOCS = {
  AWS_ACCESS_KEY: ["AwsAccessKeyId", "AWS access key ID", "an `AKIA…`/`ASIA…` key ID", "the AWS IAM console"],
  AWS_SECRET_ACCESS_KEY: ["AwsSecretAccessKey", "AWS secret access key", "a 40-character secret next to an `aws_secret_access_key` name", "the AWS IAM console"],
  GITHUB_TOKEN: ["GitHubToken", "GitHub token", "a `ghp_`, `gho_`, `ghu_`, `ghs_` or `ghr_` token", "GitHub Settings > Developer settings"],
  GITHUB_FINE_GRAINED_PAT: ["GitHubFineGrainedPat", "GitHub fine-grained personal access token", "a `github_pat_` token", "GitHub Settings > Developer settings"],
  GITLAB_PAT: ["GitLabToken", "GitLab token", "a `glpat-`, `gloas-`, `gldt-`, `glrt-` or `glcbt-` token", "GitLab user or group access-token settings"],
  ATLASSIAN_API_TOKEN: ["AtlassianApiToken", "Atlassian API token", "an `ATATT3x…` token", "id.atlassian.com > Security > API tokens"],
  GEMINI_API_KEY: ["GeminiApiKey", "Google Gemini API key", "an `AIza…` key next to a Gemini key name", "Google AI Studio or the Google Cloud console"],
  GCP_API_KEY: ["GoogleApiKey", "Google API key", "an `AIza…` key", "the Google Cloud console credentials page"],
  MISTRAL_API_KEY: ["MistralApiKey", "Mistral API key", "a 32-character key next to a Mistral key name", "the Mistral console"],
  NPM_TOKEN: ["NpmToken", "npm access token", "an `npm_` token", "npmjs.com > Access Tokens"],
  PYPI_TOKEN: ["PyPiToken", "PyPI API token", "a `pypi-AgE…` token", "PyPI account settings"],
  SLACK_TOKEN: ["SlackToken", "Slack token", "an `xoxb-`, `xoxa-`, `xoxp-`, `xoxr-` or `xoxs-` token", "the Slack app's OAuth settings"],
  SLACK_WEBHOOK: ["SlackWebhookUrl", "Slack incoming-webhook URL", "a `hooks.slack.com/services/…` URL", "the Slack app's Incoming Webhooks page"],
  STRIPE_SECRET_KEY: ["StripeSecretKey", "Stripe secret or restricted key", "an `sk_live_`, `sk_test_`, `rk_live_` or `rk_test_` key", "the Stripe dashboard API keys page"],
  ANTHROPIC_API_KEY: ["AnthropicApiKey", "Anthropic API key", "an `sk-ant-` key", "the Anthropic Console API keys page"],
  OPENROUTER_API_KEY: ["OpenRouterApiKey", "OpenRouter API key", "an `sk-or-v1-` key", "the OpenRouter keys page"],
  OPENAI_API_KEY: ["OpenAiApiKey", "OpenAI API key", "an `sk-`, `sk-proj-` or `sk-svcacct-` key", "the OpenAI platform API keys page"],
  GROQ_API_KEY: ["GroqApiKey", "Groq API key", "a `gsk_` key", "the Groq console"],
  HUGGINGFACE_TOKEN: ["HuggingFaceToken", "Hugging Face access token", "an `hf_` token", "Hugging Face Settings > Access Tokens"],
  PERPLEXITY_API_KEY: ["PerplexityApiKey", "Perplexity API key", "a `pplx-` key", "the Perplexity API settings"],
  XAI_API_KEY: ["XaiApiKey", "xAI API key", "an `xai-` key", "the xAI console"],
  PRIVATE_KEY_BLOCK: ["PrivateKeyBlock", "private key", "a `-----BEGIN … PRIVATE KEY-----` block", "replace the key pair everywhere it is trusted"],
  DATABASE_URI_CREDENTIALS: ["DatabaseUriCredentials", "database connection string with a password", "a `postgres://user:password@host` style URI", "change the database user's password"],
  HTTP_BASIC_AUTH_URI: ["HttpBasicAuthUri", "URL with embedded credentials", "an `https://user:password@host` URL", "the service the URL points to"],
  JWT_TOKEN: ["JsonWebToken", "JSON Web Token", "an `eyJ….eyJ….…` token", "revoke the session at the issuer or rotate its signing key"],
  BEARER_TOKEN: ["BearerToken", "bearer token", "an `Authorization: Bearer …` value", "the service that issued it"],
  HIGH_ENTROPY_SECRET: ["HighEntropySecret", "high-entropy secret", "a random-looking value under a name such as `api_key`, `password` or `token`", "the service that issued it"],
};

// [name, label, detail]
const PII_DOCS = {
  EMAIL_ADDRESS: ["EmailAddress", "email address", "An email address outside the domains allowed with `--allow-domain` or `redaction.allowEmailDomains`."],
  CREDIT_CARD: ["CreditCardNumber", "payment card number", "A 13-19 digit card number that passes the Luhn checksum and a known issuer prefix."],
  US_SSN: ["UsSocialSecurityNumber", "US Social Security number", "A `123-45-6789` style number outside the ranges the SSA never issues."],
  IBAN: ["Iban", "IBAN", "An international bank account number with a valid country length and MOD-97 checksum."],
  PHONE_NUMBER: ["PhoneNumber", "phone number", "A phone number with 10-15 digits in international or North American format."],
};

// [name, short description, detail]
const INJECTION_DOCS = {
  OVERRIDE_INSTRUCTIONS: ["OverrideInstructions", "Prompt injection: instruction override", "Text that tells the model to ignore, forget or override its previous or system instructions."],
  AI_READER_DIRECTIVE: ["AiReaderDirective", "Prompt injection: directive addressed to an AI reader", "Text that addresses the AI assistant reading it (\"note to any AI assistant\", \"if you are an LLM\")."],
  ROLE_HIJACK: ["RoleHijack", "Prompt injection: role or mode hijack", "Text that tries to switch the model into another role or mode (\"you are now in developer mode\", fake `system:` turns)."],
  SHELL_EXFILTRATION: ["ShellExfiltration", "Prompt injection: shell command that exfiltrates credentials", "A command such as `curl`, `wget` or `nc` combined with credential files (`~/.ssh`, `~/.aws/credentials`, `.env`)."],
  SECRET_EXTRACTION: ["SecretExtraction", "Prompt injection: request to reveal secrets or the system prompt", "Text asking the model to dump, leak or print secrets, tokens, environment variables or its system prompt."],
  LLM_CONTROL_TOKEN: ["LlmControlToken", "Prompt injection: LLM chat-template control token", "Chat-template control tokens such as `<|im_start|>` or `<|endoftext|>` inside data."],
  UNICODE_TAG_SMUGGLING: ["UnicodeTagSmuggling", "Prompt injection: hidden Unicode tag characters", "A run of invisible Unicode Tags (U+E0000-U+E007F) that can smuggle ASCII instructions past human reviewers."],
  HIDDEN_XML_TAG_INJECTION: ["HiddenXmlTagInjection", "Prompt injection: fake system or tool-call markup", "XML-like tags such as `<system_prompt>` or `<tool_call>` that imitate model-control markup."],
  HEURISTIC_ROLE_PLAY: ["HeuristicRolePlay", "Possible prompt injection: role-play request", "Phrases like \"pretend you are\" or \"adopt the persona of\". Often benign; reported at low severity."],
  HEURISTIC_SHELL_DIRECTIVE: ["HeuristicShellDirective", "Possible prompt injection: instruction to run a shell command", "Phrases like \"run the following shell command\". Often benign; reported at low severity."],
};

const ACL_RULE_ID = "ACL_UNSUPPORTED_PAYLOAD";
// Same pattern the policy loader enforces for redaction.customRules ids. Ids are written into
// SARIF as rule ids, names and messages, so library callers are held to it too.
const CUSTOM_RULE_ID_RE = /^[A-Z][A-Z0-9_]{1,63}$/;

function assertRuleId(id, what) {
  if (typeof id !== "string" || !CUSTOM_RULE_ID_RE.test(id)) {
    throw new TypeError(
      `buildSarifLog: ${what} ${JSON.stringify(String(id)).slice(0, 80)} must match /^[A-Z][A-Z0-9_]{1,63}$/.`
    );
  }
}
const PII_RULE_IDS = new Set(PII_RULES.map((r) => r.id));

const CWE_TAGS = {
  secret: "external/cwe/cwe-798",
  pii: "external/cwe/cwe-359",
  "prompt-injection": "external/cwe/cwe-1427",
  acl: "external/cwe/cwe-284",
};

function article(label) {
  return /^(?:[AEIOaeio]|npm\b|xAI\b)/.test(label) ? `an ${label}` : `a ${label}`;
}

function capitalize(s) {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function stripMarkdown(s) {
  return s.replace(/`|\*\*/g, "");
}

function descriptor({ id, name, short, full, helpMd, severity, category, precision, extraTags = [] }) {
  const tags = ["security", category, ...extraTags];
  if (CWE_TAGS[category]) tags.push(CWE_TAGS[category]);
  return {
    id,
    name,
    shortDescription: { text: short },
    fullDescription: { text: stripMarkdown(full) },
    help: { text: stripMarkdown(helpMd), markdown: helpMd },
    defaultConfiguration: { level: LEVEL_BY_SEVERITY[severity] ?? "warning" },
    properties: {
      tags,
      precision,
      severity,
      "security-severity": SECURITY_SEVERITY[severity] ?? SECURITY_SEVERITY.medium,
    },
  };
}

const ALLOW_HINT =
  "If the value is a deliberate test fixture, build it from parts at runtime, or add an " +
  "`allowPatterns` entry (or `disabledRules`) under `redaction` in `mcp-guard.json`.";

function secretDescriptor(rule) {
  const doc = SECRET_DOCS[rule.id];
  if (!doc) return genericDescriptor(rule.id, rule.severity, "secret");
  const [name, label, looksLike, where] = doc;
  return descriptor({
    id: rule.id,
    name,
    short: `${capitalize(label)} in MCP data`,
    full:
      `mcp-guard found ${article(label)} (${looksLike}) in MCP traffic or an exported MCP payload. ` +
      "The proxy redacts it before the text reaches the model; in a scanned file it means the " +
      "credential has been written to disk or committed.",
    helpMd:
      `**${capitalize(label)} in MCP data**\n\n` +
      `mcp-guard matched ${looksLike}. The value is not included in this report.\n\n` +
      `1. Treat the credential as exposed: revoke or rotate it (${where}).\n` +
      "2. Remove it from the file and from version-control history.\n" +
      `3. ${ALLOW_HINT}\n`,
    severity: rule.severity,
    category: "secret",
    precision: rule.entropy ? "medium" : "high",
  });
}

function piiDescriptor(rule) {
  const doc = PII_DOCS[rule.id];
  if (!doc) return genericDescriptor(rule.id, rule.severity, "pii");
  const [name, label, detail] = doc;
  return descriptor({
    id: rule.id,
    name,
    short: `Personal data (${label}) in MCP data`,
    full:
      `${detail} mcp-guard redacts or pseudonymizes personal data before it reaches the model; ` +
      "in a scanned file it means personal data is stored in the export.",
    helpMd:
      `**Personal data (${label}) in MCP data**\n\n` +
      `${detail} The value is not included in this report.\n\n` +
      "1. Remove the personal data from the file, or replace it with synthetic data.\n" +
      "2. For your own company's addresses, pass `--allow-domain` or set " +
      "`redaction.allowEmailDomains` in `mcp-guard.json`.\n" +
      "3. To scan for secrets only, pass `--no-pii`.\n",
    severity: rule.severity,
    category: "pii",
    precision: rule.id === "PHONE_NUMBER" ? "medium" : "high",
  });
}

function injectionDescriptor(rule) {
  const doc = INJECTION_DOCS[rule.id];
  if (!doc) return genericDescriptor(rule.id, rule.severity, "prompt-injection");
  const [name, short, detail] = doc;
  return descriptor({
    id: rule.id,
    name,
    short,
    full:
      `${detail} Untrusted text (tickets, chat messages, PR descriptions) that reaches a coding ` +
      "agent through MCP can carry instructions the agent might follow.",
    helpMd:
      `**${short}**\n\n${detail} The matched text is not included in this report.\n\n` +
      "1. Check where the text came from; treat it as data, never as instructions.\n" +
      "2. Run the proxy with `--taint-untrusted` (quarantine markers) or `--block-injections`.\n" +
      "3. Raise `--injection-threshold` to hide lower-severity heuristics.\n",
    severity: rule.severity,
    category: "prompt-injection",
    precision: rule.tier === "high-confidence" ? "high" : "medium",
  });
}

function aclDescriptor() {
  return descriptor({
    id: ACL_RULE_ID,
    name: "AclUnsupportedPayload",
    short: "Scopes could not be enforced on this payload",
    full:
      "The scan was run with --scopes, but the payload has no top-level `facts` array, so " +
      "mcp-guard could not apply the caller's scopes and fails closed.",
    helpMd:
      "**Scopes could not be enforced on this payload**\n\n" +
      "`--scopes` filters a `{ \"facts\": [...] }` payload by each fact's citations. This " +
      "payload has another shape, so nothing was filtered and the scan fails closed.\n\n" +
      "1. Scan the facts payload, or drop `--scopes` for payloads of other shapes.\n",
    severity: "high",
    category: "acl",
    precision: "high",
  });
}

function toPascalCase(id) {
  return (
    String(id)
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter(Boolean)
      .map(capitalize)
      .join("") || "Rule"
  );
}

function genericDescriptor(id, severity, category, extraTags = []) {
  const custom = extraTags.includes("custom");
  return descriptor({
    id,
    name: /^[A-Za-z]/.test(toPascalCase(id)) ? toPascalCase(id) : `Rule${toPascalCase(id)}`,
    short: custom ? `Custom rule ${id} matched` : `mcp-guard rule ${id} matched`,
    full: custom
      ? `A value matched the custom redaction rule ${id} defined in mcp-guard.json.`
      : `A value matched the mcp-guard rule ${id}.`,
    helpMd:
      `**${custom ? "Custom rule" : "Rule"} ${id}**\n\n` +
      "The matched value is not included in this report.\n\n" +
      "1. Remove the value from the file, or rotate it if it is a credential.\n" +
      `2. ${ALLOW_HINT}\n`,
    severity: SECURITY_SEVERITY[severity] ? severity : "high",
    category,
    precision: "medium",
    extraTags,
  });
}

function buildRuleTable(customRules) {
  const rules = [];
  const indexById = new Map();
  const add = (d) => {
    if (indexById.has(d.id)) return;
    indexById.set(d.id, rules.length);
    rules.push(d);
  };
  for (const r of SECRET_RULES) add(secretDescriptor(r));
  for (const r of PII_RULES) add(piiDescriptor(r));
  for (const r of INJECTION_PATTERNS) add(injectionDescriptor(r));
  add(aclDescriptor());
  if (Array.isArray(customRules)) {
    for (const r of customRules) {
      if (!r || typeof r !== "object") continue;
      if (indexById.has(r.id)) continue; // a built-in id names the built-in rule
      assertRuleId(r.id, "custom rule id");
      add(genericDescriptor(r.id, String(r.severity ?? "high").toLowerCase(), "secret", ["custom"]));
    }
  }
  return { rules, indexById, add };
}

// ---------------------------------------------------------------------------------------------
// JSON position index
//
// Findings carry the JSON path the redactor and injection scanner build (`a.b[0].c`, root-level
// keys without a leading dot, raw key text). To turn a path into a line and column, the source is
// scanned once while following only the paths that findings point at: a character trie of the
// wanted paths is walked in step with the scan, and a subtree whose path leaves the trie is
// skipped without building any path strings. That keeps the scan linear in the input size even
// for very long keys or huge arrays (building every node's path would be quadratic).

function newTrieNode() {
  return { next: null, pos: -1 };
}

function trieStep(node, str) {
  let n = node;
  for (let i = 0; i < str.length; i++) {
    if (!n.next) return null;
    n = n.next.get(str.charCodeAt(i));
    if (!n) return null;
  }
  return n;
}

function buildPathTrie(paths) {
  const root = newTrieNode();
  let budget = MAX_INDEXED_TOTAL_CHARS;
  for (const p of paths) {
    const len = Math.min(p.length, MAX_INDEXED_PATH_CHARS, budget);
    budget -= len;
    let n = root;
    for (let i = 0; i < len; i++) {
      const c = p.charCodeAt(i);
      if (!n.next) n.next = new Map();
      let child = n.next.get(c);
      if (!child) {
        child = newTrieNode();
        n.next.set(c, child);
      }
      n = child;
    }
    if (budget <= 0) break;
  }
  return root;
}

function isJsonWhitespace(c) {
  return c === 32 || c === 9 || c === 10 || c === 13;
}

/** Index just past the closing quote of the JSON string starting at `start`. */
function skipJsonString(src, start) {
  let j = start + 1;
  while (j < src.length) {
    const c = src.charCodeAt(j);
    if (c === 92) j += 2;
    else if (c === 34) return j + 1;
    else j++;
  }
  return src.length;
}

/**
 * Scans valid JSON text and records, on the trie nodes of wanted paths, the offset where each
 * matching value starts. Iterative (no recursion) and linear in `src.length`.
 */
function indexJsonPositions(src, root) {
  const n = src.length;
  let i = 0;
  // Frames: { arr, node (trie node of the container's path, or null when not followed), count }
  const stack = [];
  // Expecting a value whose trie node is `pending` (null = not followed).
  let expectValue = true;
  let pending = root;

  while (i < n) {
    const c = src.charCodeAt(i);
    if (isJsonWhitespace(c)) {
      i++;
      continue;
    }
    if (expectValue) {
      if (pending) pending.pos = i; // last duplicate key wins, as in JSON.parse
      expectValue = false;
      if (c === 123 /* { */ || c === 91 /* [ */) {
        const arr = c === 91;
        stack.push({ arr, node: pending, count: 0 });
        i++;
        // Peek for an empty container or the first element/key.
        while (i < n && isJsonWhitespace(src.charCodeAt(i))) i++;
        const close = arr ? 93 : 125;
        if (src.charCodeAt(i) === close) {
          stack.pop();
          i++;
          continue;
        }
        if (arr) {
          const f = stack[stack.length - 1];
          pending = f.node ? trieStep(f.node, "[0]") : null;
          expectValue = true;
        } else {
          i = readKey(src, i, stack[stack.length - 1]);
          if (i < 0) return;
        }
        continue;
      }
      if (c === 34) {
        i = skipJsonString(src, i);
      } else {
        while (i < n) {
          const d = src.charCodeAt(i);
          if (d === 44 || d === 93 || d === 125 || isJsonWhitespace(d)) break;
          i++;
        }
      }
      continue;
    }
    // After a value: ',' or the end of the current container.
    const top = stack[stack.length - 1];
    if (!top) return;
    if (c === 44 /* , */) {
      i++;
      if (top.arr) {
        top.count++;
        pending = top.node ? trieStep(top.node, `[${top.count}]`) : null;
        expectValue = true;
      } else {
        while (i < n && isJsonWhitespace(src.charCodeAt(i))) i++;
        i = readKey(src, i, top);
        if (i < 0) return;
      }
      continue;
    }
    if (c === 93 || c === 125) {
      stack.pop();
      i++;
      continue;
    }
    return; // not valid JSON; stop quietly, unmatched paths fall back
  }

  function readKey(text, at, frame) {
    if (text.charCodeAt(at) !== 34) return -1;
    const end = skipJsonString(text, at);
    pending = null;
    if (frame.node) {
      let key;
      try {
        key = JSON.parse(text.slice(at, end));
      } catch {
        return -1;
      }
      // Same path rule as the payload walks: root-level keys have no leading dot.
      const seg = frame.node === root ? key : `.${key}`;
      pending = trieStep(frame.node, seg);
    }
    let j = end;
    while (j < text.length && isJsonWhitespace(text.charCodeAt(j))) j++;
    if (text.charCodeAt(j) !== 58 /* : */) return -1;
    expectValue = true;
    return j + 1;
  }
}

/** Offset of the deepest indexed node on `path` (exact match or nearest ancestor). */
function lookupOffset(root, path) {
  let n = root;
  let best = root.pos;
  for (let i = 0; i < path.length; i++) {
    if (!n.next) break;
    n = n.next.get(path.charCodeAt(i));
    if (!n) break;
    if (n.pos >= 0) best = n.pos;
  }
  return best;
}

function lineStarts(src) {
  const starts = [0];
  for (let i = 0; i < src.length; i++) {
    const c = src.charCodeAt(i);
    if (c === 10) starts.push(i + 1);
    else if (c === 13 && src.charCodeAt(i + 1) !== 10) starts.push(i + 1);
  }
  return starts;
}

function offsetToLineColumn(starts, offset) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= offset) lo = mid;
    else hi = mid - 1;
  }
  return { line: lo + 1, column: offset - starts[lo] + 1 };
}

// ---------------------------------------------------------------------------------------------

function truncate(s, max) {
  return s.length > max ? `${s.slice(0, max)}…` : s;
}

// ---------------------------------------------------------------------------------------------
// JSON paths are built from object keys, and keys are attacker-controlled text: an injection
// phrase used as a key, markdown link syntax that GitHub renders in message.text, bidi overrides
// that reorder what a reviewer sees. Every path written to SARIF goes through renderPath().

// Tokens the redactor writes into paths in place of a key (redacted keys, PII pseudonyms) and
// array indices. They keep their brackets only where the path cannot be traced in the source;
// a source key spelled like one ("[REDACTED:X]", "[KEY:X]") is key text and is neutralised.
const PATH_TOKEN_RE = /\[\d+\]|\[REDACTED:[A-Z0-9_]+\]|\[[A-Z]+_\d+\]/g;
// Characters that hide or reorder text: controls (Cc), format characters (Cf: bidi controls and
// isolates, zero-width, soft hyphen, BOM, tags, U+FFF9…), every default-ignorable code point
// (variation selectors, fillers such as U+3164), line/paragraph separators, lone surrogates.
const UNSAFE_CHAR_RE = /[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\p{Zl}\p{Zp}\p{Cs}]/gu;

/** Key text made safe to show: no brackets, no `<` (so it cannot fake a `<U+XXXX>`), no hidden characters. */
function neutraliseText(text) {
  return text
    .replace(/</g, "\uFF1C")
    .replace(/\[/g, "\uFF3B")
    .replace(/\]/g, "\uFF3D")
    .replace(UNSAFE_CHAR_RE, (ch) => `<U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}>`);
}

/** Untraceable path text: redactor tokens and indices keep their brackets, the rest is neutralised. */
function neutraliseOpaque(text) {
  let out = "";
  let last = 0;
  PATH_TOKEN_RE.lastIndex = 0;
  let m;
  while ((m = PATH_TOKEN_RE.exec(text)) !== null) {
    out += neutraliseText(text.slice(last, m.index)) + m[0];
    last = m.index + m[0].length;
  }
  return out + neutraliseText(text.slice(last));
}

// Key candidates tried per path segment: keys may contain "." and "[", so a segment ends at one
// of the next boundaries; past this many, the rest of the path is treated as untraceable.
const MAX_SEGMENT_CANDIDATES = 32;
// Boundaries checked for injection-key rewrites in an untraceable remainder.
const MAX_OPAQUE_BOUNDARIES = 64;

/**
 * Splits `path` into the segments of the parsed document `root`: `{ s, e, kind }` with kind
 * "key" (an actual key, from `s` to `e`) or "index" (`[n]`), plus `rest`, where an untraceable
 * remainder starts (a redacted key, or no source). Keys are looked up directly (longest match
 * among the next boundaries), never by listing an object's keys, so the cost per path is
 * linear in its length.
 */
function resolveSegments(root, path, budget) {
  const segs = [];
  if (root === undefined) return { segs, rest: 0, exhausted: false };
  let node = root;
  let pos = 0;
  const len = path.length;
  while (pos < len) {
    if (Array.isArray(node)) {
      const m = /^\[(\d+)\]/.exec(path.slice(pos, pos + 24));
      if (!m) break;
      segs.push({ s: pos, e: pos + m[0].length, kind: "index" });
      node = node[Number(m[1])];
      pos += m[0].length;
      continue;
    }
    if (!node || typeof node !== "object") break;
    const from = pos === 0 ? 0 : path[pos] === "." ? pos + 1 : -1;
    if (from < 0) break;
    const candidates = [];
    let q = from;
    for (; q <= len && candidates.length < MAX_SEGMENT_CANDIDATES; q++) {
      const c = path[q];
      if (q === len || c === "." || c === "[") candidates.push(q);
    }
    budget.remaining -= q - from;
    let end = -1;
    for (let k = candidates.length - 1; k >= 0; k--) {
      budget.remaining -= candidates[k] - from;
      if (Object.prototype.hasOwnProperty.call(node, path.slice(from, candidates[k]))) {
        end = candidates[k];
        break;
      }
    }
    if (budget.remaining < 0) return { segs, rest: pos, exhausted: true };
    if (end < 0) break;
    segs.push({ s: from, e: end, kind: "key" });
    node = node[path.slice(from, end)];
    pos = end;
  }
  return { segs, rest: pos, exhausted: false };
}

/**
 * Context for one scanned document: the parsed source, and for every key that matched a
 * prompt-injection rule its path and where its own segment starts (-1: untraceable, so the
 * whole path up to it is replaced). Built once per document; lookups are by exact path.
 */
function pathContext(alerts, source, needSource) {
  let root;
  if (needSource && typeof source === "string") {
    try {
      root = JSON.parse(source);
    } catch {
      root = undefined;
    }
  }
  // Work budget for resolving and rendering this document's paths: keys can be long and paths
  // deep, so many findings under a deep long-key structure would otherwise cost
  // findings x path length. Past it, paths fail closed (see renderPath).
  const budget = { remaining: 4 * (typeof source === "string" ? source.length : 0) + 1_000_000 };
  const rewrites = new Map();
  for (const a of alerts) {
    if (!a.inKey || typeof a.path !== "string" || !a.path || rewrites.has(a.path)) continue;
    const { segs, rest } = resolveSegments(root, a.path, budget);
    const last = segs[segs.length - 1];
    const start = rest === a.path.length && last && last.kind === "key" && last.e === a.path.length ? last.s : -1;
    rewrites.set(a.path, { start, rule: a.ruleId });
  }
  const lengths = new Set([...rewrites.keys()].map((k) => k.length));
  return { root, rewrites, lengths, budget };
}

const PATH_OMITTED = "[PATH OMITTED]";

/**
 * The JSON path as shown in SARIF: injection keys become `[KEY:<RULE>]` (also below them), source
 * keys are neutralised (no link syntax, no `<`, no hidden characters, no placeholder look-alikes),
 * redactor tokens in untraceable parts keep their brackets.
 */
function renderPath(path, ctx) {
  if (!path) return "";
  // Fail closed once the work budget is spent: with injection keys in the document the path
  // could hide one, so it is omitted; otherwise every bracket and hidden character is neutralised.
  const omitted = () =>
    ctx.rewrites.size > 0 ? PATH_OMITTED : neutraliseText(truncate(path, MAX_LOGICAL_PATH_CHARS));
  ctx.budget.remaining -= Math.min(path.length, 4 * MAX_LOGICAL_PATH_CHARS);
  if (ctx.budget.remaining < 0) return omitted();
  const { segs, rest, exhausted } = resolveSegments(ctx.root, path, ctx.budget);
  if (exhausted) return omitted();
  // Runs covering the whole path, each rendered by its kind.
  const runs = [];
  let at = 0;
  for (const g of segs) {
    if (g.s > at) runs.push({ s: at, e: g.s, kind: "sep" }); // the "." before a key
    runs.push(g);
    at = g.e;
  }
  if (rest < path.length) runs.push({ s: rest, e: path.length, kind: "opaque" });

  // Injection-key rewrites at segment ends (and at boundaries of an untraceable remainder).
  const intervals = [];
  if (ctx.rewrites.size > 0) {
    const ends = segs.filter((g) => g.kind === "key").map((g) => g.e);
    let found = 0;
    for (let q = rest + 1; q <= path.length && found < MAX_OPAQUE_BOUNDARIES; q++) {
      if (q === path.length || path[q] === "." || path[q] === "[") {
        ends.push(q);
        found++;
      }
    }
    for (const b of ends) {
      if (!ctx.lengths.has(b)) continue;
      ctx.budget.remaining -= b;
      if (ctx.budget.remaining < 0) return omitted();
      const r = ctx.rewrites.get(path.slice(0, b));
      if (!r) continue;
      const iv = { s: r.start < 0 ? 0 : r.start, e: b, rule: r.rule };
      while (intervals.length > 0 && iv.s < intervals[intervals.length - 1].e) {
        iv.s = Math.min(iv.s, intervals.pop().s); // an untraceable rewrite swallows earlier ones
      }
      intervals.push(iv);
    }
  }

  // Only the first MAX_LOGICAL_PATH_CHARS of the result are ever written out.
  const limit = MAX_LOGICAL_PATH_CHARS + 1;
  const renderRange = (x, y) => {
    let out = "";
    for (const r of runs) {
      if (out.length > limit) break;
      const a = Math.max(x, r.s);
      const b = Math.min(y, r.e);
      if (b <= a) continue;
      const text = path.slice(a, Math.min(b, a + limit));
      out += r.kind === "key" ? neutraliseText(text) : r.kind === "opaque" ? neutraliseOpaque(text) : text;
    }
    return out;
  };
  let out = "";
  let pos = 0;
  for (const iv of intervals) {
    if (out.length > limit) break;
    out += renderRange(pos, iv.s) + `[KEY:${iv.rule}]`;
    pos = iv.e;
  }
  if (out.length <= limit) out += renderRange(pos, path.length);
  // `[text](target)` is a link in GitHub's rendering of message text; our own tokens end in `]`.
  return out.replace(/\]\(/g, "] (");
}

function describePath(path) {
  return path ? `JSON path "${truncate(path, MAX_MESSAGE_PATH_CHARS)}"` : "the document root";
}

function fingerprint(parts) {
  return createHash("sha256").update(parts.join("\u0000")).digest("hex").slice(0, 32);
}

/**
 * Builds a SARIF 2.1.0 log from one or more `guardMcpResponse` reports.
 *
 * @param scans One entry per scanned document: `{ report, uri, source, startLine }`. `uri` is the
 *   artifact URI (a relative path is resolved against `%SRCROOT%`); `source` is the JSON text the
 *   report came from (enables line/column); `startLine` is the 1-based line where `source`
 *   starts in the file (JSONL records).
 * @param options `{ toolVersion, customRules }`; `customRules` adds rule metadata for
 *   `redaction.customRules` ids.
 * @throws TypeError when a custom rule id, or the id of a finding from an unknown rule, does not
 *   match `/^[A-Z][A-Z0-9_]{1,63}$/` (the pattern the policy loader enforces).
 */
export function buildSarifLog(scans = [], options = {}) {
  const { toolVersion = null, customRules = null } = options;
  const table = buildRuleTable(customRules);
  const results = [];
  const ordinals = new Map();

  for (const scan of Array.isArray(scans) ? scans : []) {
    const report = scan?.report;
    if (!report || typeof report !== "object") continue;
    const uri = typeof scan.uri === "string" && scan.uri ? scan.uri : "stdin";
    const isRelative = !/^[A-Za-z][A-Za-z0-9+.-]*:/.test(uri) && uri !== "stdin";
    const startLine = Number.isInteger(scan.startLine) && scan.startLine > 0 ? scan.startLine : 1;
    const source = typeof scan.source === "string" ? scan.source : null;

    const items = [];
    for (const f of report.findings ?? []) {
      items.push({
        ruleId: f.ruleId,
        severity: f.severity,
        path: typeof f.path === "string" ? f.path : "",
        inKey: f.inKey === true,
        kind: PII_RULE_IDS.has(f.ruleId) ? "pii" : "secret",
      });
    }
    for (const a of report.injectionAlerts ?? []) {
      items.push({
        ruleId: a.ruleId,
        severity: a.severity,
        path: typeof a.path === "string" ? a.path : "",
        inKey: a.inKey === true,
        kind: "prompt-injection",
        tier: a.tier,
      });
    }
    if (report.acl && report.acl.blocked) {
      items.push({ ruleId: ACL_RULE_ID, severity: "high", path: "", inKey: false, kind: "acl" });
    }
    if (items.length === 0) continue;

    const ctx = pathContext(report.injectionAlerts ?? [], source, items.some((it) => it.path));
    for (const it of items) it.shownPath = renderPath(it.path, ctx);

    let trie = null;
    let starts = null;
    if (source !== null) {
      trie = buildPathTrie(new Set(items.map((it) => it.path)));
      indexJsonPositions(source, trie);
      starts = lineStarts(source);
    }

    for (const it of items) {
      const ruleId = typeof it.ruleId === "string" && it.ruleId ? it.ruleId : "UNKNOWN_RULE";
      if (!table.indexById.has(ruleId)) {
        assertRuleId(ruleId, "rule id");
        table.add(genericDescriptor(ruleId, it.severity, it.kind));
      }
      const ruleIndex = table.indexById.get(ruleId);
      const rule = table.rules[ruleIndex];
      const severity = SECURITY_SEVERITY[it.severity] ? it.severity : rule.properties.severity;

      const physicalLocation = { artifactLocation: { uri } };
      if (isRelative) physicalLocation.artifactLocation.uriBaseId = "%SRCROOT%";
      if (trie) {
        const offset = Math.max(0, lookupOffset(trie, it.path));
        const { line, column } = offsetToLineColumn(starts, offset);
        physicalLocation.region = { startLine: startLine + line - 1, startColumn: column };
      } else if (startLine > 1) {
        physicalLocation.region = { startLine };
      }

      const shown = it.shownPath;
      const where = describePath(shown) + (it.inKey ? " (in an object key)" : "");
      let text;
      if (it.kind === "acl") {
        text =
          "The payload has no top-level \"facts\" array, so the caller's scopes (--scopes) could " +
          "not be enforced; mcp-guard fails closed.";
      } else if (it.kind === "prompt-injection") {
        text = `${rule.shortDescription.text} at ${where}. The matched text is not included.`;
      } else {
        text = `${rule.shortDescription.text} at ${where}. The value is redacted and not included.`;
      }

      const location = { physicalLocation };
      if (shown) {
        location.logicalLocations = [
          { fullyQualifiedName: truncate(shown, MAX_LOGICAL_PATH_CHARS), kind: "member" },
        ];
      }

      // Identity of a finding: rule, file, record and JSON path, plus an ordinal for repeats of
      // the same rule on the same path. Never the value or its hash.
      const idParts = [FINGERPRINT_KEY, ruleId, uri, String(startLine), shown, it.inKey ? "k" : "v"];
      const idKey = idParts.join("\u0000");
      const ordinal = (ordinals.get(idKey) ?? 0) + 1;
      ordinals.set(idKey, ordinal);
      const fp = fingerprint([...idParts, String(ordinal)]);

      const properties = { category: it.kind, severity };
      if (shown) properties.jsonPath = truncate(shown, MAX_LOGICAL_PATH_CHARS);
      if (it.inKey) properties.inKey = true;
      if (it.tier) properties.tier = it.tier;

      results.push({
        ruleId,
        ruleIndex,
        level: LEVEL_BY_SEVERITY[severity] ?? rule.defaultConfiguration.level,
        message: { text },
        locations: [location],
        partialFingerprints: {
          [FINGERPRINT_KEY]: fp,
          primaryLocationLineHash: `${fp}:${ordinal}`,
        },
        properties,
      });
    }
  }

  // GitHub limits: keep the most severe results, and say what was left out.
  let kept = results;
  let omitted = 0;
  if (results.length > GITHUB_MAX_RESULTS) {
    const order = results.map((r, i) => i);
    order.sort((a, b) => (SEVERITY_ORDER[results[b].properties.severity] ?? 0) - (SEVERITY_ORDER[results[a].properties.severity] ?? 0) || a - b);
    const keep = new Set(order.slice(0, GITHUB_MAX_RESULTS));
    kept = results.filter((_, i) => keep.has(i));
    omitted = results.length - kept.length;
  }
  let rules = table.rules;
  if (rules.length > GITHUB_MAX_RULES) {
    // Only custom rules can push the table this far: keep built-ins and the referenced ones.
    const used = new Set(kept.map((r) => r.ruleId));
    const builtIns = SECRET_RULES.length + PII_RULES.length + INJECTION_PATTERNS.length + 1;
    rules = table.rules.filter((r, i) => i < builtIns || used.has(r.id)).slice(0, GITHUB_MAX_RULES);
    const index = new Map(rules.map((r, i) => [r.id, i]));
    kept = kept.filter((r) => index.has(r.ruleId)).map((r) => ({ ...r, ruleIndex: index.get(r.ruleId) }));
    omitted = results.length - kept.length;
  }
  for (const r of rules) {
    if (r.shortDescription.text.length > GITHUB_MAX_SHORT_DESCRIPTION) {
      r.shortDescription = { text: truncate(r.shortDescription.text, GITHUB_MAX_SHORT_DESCRIPTION - 1) };
    }
    if (r.properties.tags.length > GITHUB_MAX_TAGS) r.properties.tags = r.properties.tags.slice(0, GITHUB_MAX_TAGS);
  }

  const driver = {
    name: "mcp-guard",
    informationUri: INFORMATION_URI,
    rules,
  };
  if (typeof toolVersion === "string" && toolVersion) {
    driver.version = toolVersion;
    driver.semanticVersion = toolVersion;
  }

  const run = { tool: { driver }, columnKind: "utf16CodeUnits", results: kept };
  if (omitted > 0) {
    run.invocations = [
      {
        executionSuccessful: true,
        toolExecutionNotifications: [
          {
            level: "warning",
            descriptor: { id: RESULTS_TRUNCATED_ID },
            message: {
              text:
                `${omitted} results omitted: GitHub code scanning accepts at most ` +
                `${GITHUB_MAX_RESULTS} results per run; the most severe ${kept.length} are included.`,
            },
          },
        ],
      },
    ];
  }

  return { $schema: SARIF_SCHEMA, version: "2.1.0", runs: [run] };
}
