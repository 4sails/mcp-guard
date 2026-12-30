/**
 * Deterministic secret & PII redactor for Jira, Slack, Git, and MCP tool payloads.
 * Runs synchronously with zero external dependencies before any text hits an LLM context.
 */
import { createHash } from "node:crypto";
import { performance } from "node:perf_hooks";
import { createPiiPseudonymizer } from "./pseudonymize.mjs";
import { DEFAULT_MAX_FRAME_DEPTH, frameTooDeepError } from "./limits.mjs";
import {
  OBFUSCATION_LIMITS,
  REVERSED_SECRET_HINT_RE,
  SECRET_HINT_RE,
  buildUnicodeViews,
  createDecodeBudget,
  decodedViews,
  reverseString,
  spacedOutViews,
} from "./deobfuscate.mjs";

export { DEFAULT_MAX_FRAME_DEPTH, measureJsonDepth } from "./limits.mjs";

const ALLOWED_REGEX_FLAGS = new Set(["g", "i", "m", "s", "u"]);
const REDOS_PROBES = [
  `${"a".repeat(22)}!`,
  `${"A".repeat(22)}!`,
  `${"0".repeat(22)}!`,
  `${"aA0_".repeat(6)}!`,
  `${"a-".repeat(12)}!`,
  `${" ".repeat(22)}!`,
];
const MAX_SAFE_REGEX_LEN = 2048;
const MAX_SAFE_PROBE_MS = 20;

function readQuantifierRepeat(pattern, startIdx) {
  const ch = pattern[startIdx];
  if (ch === "+" || ch === "*") {
    return { isRepeating: true, nextIdx: startIdx + 1 };
  }
  if (ch === "{") {
    const closeIdx = pattern.indexOf("}", startIdx + 1);
    if (closeIdx !== -1) {
      const body = pattern.slice(startIdx + 1, closeIdx);
      const m = body.match(/^(\d+)(?:,(\d*))?$/);
      if (m) {
        const min = Number.parseInt(m[1], 10);
        const max = m[2] === undefined ? min : m[2] === "" ? Infinity : Number.parseInt(m[2], 10);
        return { isRepeating: max > 1, nextIdx: closeIdx + 1 };
      }
    }
  }
  return { isRepeating: false, nextIdx: startIdx };
}

function assertNoCatastrophicPattern(pattern) {
  const stack = [{ hasQuantifier: false }];
  let inCharClass = false;

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === "\\") {
      const next = pattern[i + 1];
      if (!inCharClass && next) {
        if ((next >= "1" && next <= "9") || next === "k") {
          throw new Error("Unsafe regex rejected: backreferences risk ReDoS backtracking.");
        }
      }
      i++;
      continue;
    }
    if (inCharClass) {
      if (ch === "]") inCharClass = false;
      continue;
    }
    if (ch === "[") {
      inCharClass = true;
      continue;
    }
    if (ch === "(") {
      stack.push({ hasQuantifier: false });
      continue;
    }
    if (ch === ")") {
      const closed = stack.length > 1 ? stack.pop() : { hasQuantifier: false };
      const q = readQuantifierRepeat(pattern, i + 1);
      if (q.isRepeating) {
        if (closed.hasQuantifier) {
          throw new Error(
            "Unsafe regex rejected: nested repeating quantifiers risk ReDoS backtracking."
          );
        }
        stack[stack.length - 1].hasQuantifier = true;
        i = q.nextIdx - 1;
      } else if (closed.hasQuantifier) {
        stack[stack.length - 1].hasQuantifier = true;
      }
      continue;
    }

    const q = readQuantifierRepeat(pattern, i);
    if (q.isRepeating) {
      stack[stack.length - 1].hasQuantifier = true;
      i = q.nextIdx - 1;
    }
  }
}

/**
 * Compiles a user-supplied regex string with strict syntax, flag, and ReDoS safety checks.
 * Rejects invalid patterns, unsupported flags, backreferences, nested repeating quantifiers,
 * and patterns exhibiting super-linear backtracking on adversarial probes.
 */
export function compileSafeRegex(pattern, flags = "", options = {}) {
  const { requireGlobal = false, maxProbeMs = MAX_SAFE_PROBE_MS } = options;

  if (typeof pattern !== "string" || pattern.length === 0) {
    throw new Error("Invalid regex: pattern must be a non-empty string.");
  }
  if (pattern.length > MAX_SAFE_REGEX_LEN) {
    throw new Error(`Invalid regex: pattern exceeds maximum length of ${MAX_SAFE_REGEX_LEN} characters.`);
  }
  if (typeof flags !== "string") {
    throw new Error("Invalid regex: flags must be a string.");
  }

  const flagSet = new Set();
  for (const ch of flags) {
    if (!ALLOWED_REGEX_FLAGS.has(ch)) {
      throw new Error(`Invalid regex: unsupported flag "${ch}" (allowed: g, i, m, s, u).`);
    }
    flagSet.add(ch);
  }
  if (requireGlobal) flagSet.add("g");
  else flagSet.delete("g");

  assertNoCatastrophicPattern(pattern);

  const normalizedFlags = [...flagSet].sort().join("");
  let compiled;
  try {
    compiled = new RegExp(pattern, normalizedFlags);
  } catch (err) {
    throw new Error(`Invalid regex syntax: ${err.message}`);
  }

  // Probe compiled regex on short adversarial inputs to catch overlapping alternations like (a|a)+
  const probeRe = new RegExp(compiled.source, compiled.flags.replace(/g/g, ""));
  for (let i = 0; i < REDOS_PROBES.length; i++) {
    const t0 = performance.now();
    probeRe.test(REDOS_PROBES[i]);
    const elapsed = performance.now() - t0;
    if (elapsed > maxProbeMs) {
      throw new Error(
        `Unsafe regex rejected: adversarial ReDoS probe took ${elapsed.toFixed(1)}ms (limit ${maxProbeMs}ms).`
      );
    }
  }

  return compiled;
}

const IBAN_LENGTHS = Object.freeze({
  AL: 28, AD: 24, AT: 20, AZ: 28, BH: 22, BY: 28, BE: 16, BA: 20, BR: 29, BG: 22,
  CR: 22, HR: 21, CY: 28, CZ: 24, DK: 18, DO: 28, EE: 20, FO: 18, FI: 18, FR: 27,
  GE: 22, DE: 22, GI: 23, GR: 27, GL: 18, GT: 28, HU: 28, IS: 26, IQ: 23, IE: 22,
  IL: 23, IT: 27, JO: 30, KZ: 20, XK: 20, KW: 30, LV: 21, LB: 28, LI: 21, LT: 20,
  LU: 20, MK: 19, MT: 31, MR: 27, MU: 30, MC: 27, MD: 24, ME: 22, NL: 18, NO: 15,
  PK: 24, PS: 29, PL: 28, PT: 25, QA: 29, RO: 24, LC: 32, SM: 27, ST: 25, SA: 24,
  RS: 22, SC: 31, SK: 24, SI: 19, ES: 24, SE: 24, CH: 21, TL: 23, TN: 24, TR: 26,
  UA: 29, AE: 23, GB: 22, VA: 22, VG: 24,
});

/**
 * Validates a numeric string with the standard Luhn (mod-10) checksum.
 */
export function isValidLuhn(value) {
  if (typeof value !== "string") return false;
  const digits = value.replace(/[\s-]/g, "");
  if (digits.length < 13 || digits.length > 19 || !/^\d+$/.test(digits)) {
    return false;
  }
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function isValidCreditCard(value) {
  const digits = String(value).replace(/[\s-]/g, "");
  const len = digits.length;
  if (digits.startsWith("34") || digits.startsWith("37")) {
    if (len !== 15) return false;
  } else if (digits.startsWith("4")) {
    if (len !== 13 && len !== 16 && len !== 19) return false;
  } else if (digits.startsWith("5") || digits.startsWith("2")) {
    if (len !== 16) return false;
  } else if (digits.startsWith("6")) {
    if (len !== 16 && len !== 19) return false;
  } else {
    return false;
  }
  return isValidLuhn(digits);
}

/**
 * Validates an IBAN against ISO 13616 country lengths and the MOD-97 checksum.
 */
export function isValidIban(value) {
  if (typeof value !== "string") return false;
  const cleaned = value.replace(/\s+/g, "").toUpperCase();
  if (cleaned.length < 15 || cleaned.length > 34 || !/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(cleaned)) {
    return false;
  }
  const country = cleaned.slice(0, 2);
  const expectedLen = Object.prototype.hasOwnProperty.call(IBAN_LENGTHS, country)
    ? IBAN_LENGTHS[country]
    : null;
  if (!expectedLen || cleaned.length !== expectedLen) {
    return false;
  }

  const rearranged = cleaned.slice(4) + cleaned.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const val = code - 55; // A=10 .. Z=35
      remainder = (remainder * 10 + Math.floor(val / 10)) % 97;
      remainder = (remainder * 10 + (val % 10)) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

const JSON_RPC_ENVELOPE_KEYS = new Set(["jsonrpc", "id", "method"]);
const SCHEMA_METADATA_KEYS = new Set(["$schema", "$id", "$ref"]);
const SAFE_SCHEMA_URI_RE =
  /^(?:#\/[A-Za-z0-9_~/%.-]*|https?:\/\/(?:json-schema\.org|raw\.githubusercontent\.com\/4sails\/mcp-guard\/)[^\s@]*)$/;
const BASIC_AUTH_PLACEHOLDER_RE =
  /^(?:user(?:name)?|pass(?:word)?|pwd|token|secret|example|changeme|your[_-]|xxx+|\*+)$/i;

const SENSITIVE_KEY_NAME_RE =
  /(?:^|[_\-.])(?:api[_-]?key|apikey|api[_-]?secret|client[_-]?secret|secret[_-]?key|access[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?token|signing[_-]?secret|signing[_-]?key|webhook[_-]?secret|encryption[_-]?key|master[_-]?key|private[_-]?key|password|passwd|pwd|db[_-]?pass(?:word)?|secret|token|credential)(?:$|[_\-.])/i;

const SENSITIVE_CAMEL_KEY_RE =
  /(?:apiKey|apiSecret|clientSecret|secretKey|accessKey|accessToken|authToken|refreshToken|privateToken|signingSecret|signingKey|webhookSecret|encryptionKey|masterKey|privateKey|dbPassword|secretAccessKey)$/;

const NON_SECRET_KEY_NAME_RE =
  /(?:count|max|min|limit|len|length|type|kind|name|path|file|dir|url|uri|host|port|region|header|prefix|suffix|hint|policy|ttl|exp|expiry|expires|algo|algorithm|version|status|enabled|disabled|required|format|schema|ref|arn|id|ids|scope|scopes)$/i;

const AWS_SECRET_KEY_NAME_RE =
  /^(?:aws[_-]?secret(?:[_-]?access)?[_-]?key|secret[_-]?access[_-]?key|secretAccessKey)$/i;

const GEMINI_KEY_NAME_RE =
  /^(?:gemini[_-]?(?:api[_-]?)?key|google[_-]?ai[_-]?(?:api[_-]?)?key|geminiApiKey)$/i;

const MISTRAL_KEY_NAME_RE =
  /^(?:mistral[_-]?(?:api[_-]?)?key|mistralApiKey)$/i;

const PLACEHOLDER_VALUE_RE =
  /^(?:your[_-]|replace[_-]|placeholder|changeme|example[_-]|dummy[_-]|sample[_-]|fake[_-]|redacted|xxx+|000+|\*+)/i;

const ENV_REF_RE = /^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/;
const URL_RE = /^https?:\/\//i;
const PATH_RE = /^(?:\/|\.{1,2}\/|~\/)/;
const HEX_RE = /^[0-9a-fA-F]{32,}$/;

/**
 * Computes Shannon entropy (bits per character) of a string.
 */
export function shannonEntropy(str) {
  if (typeof str !== "string" || str.length === 0) return 0;
  const counts = new Map();
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function isSensitiveKeyName(key) {
  if (typeof key !== "string" || key.length === 0) return false;
  if (NON_SECRET_KEY_NAME_RE.test(key)) return false;
  return SENSITIVE_KEY_NAME_RE.test(key) || SENSITIVE_CAMEL_KEY_RE.test(key);
}

function isHighEntropySecretValue(val) {
  if (typeof val !== "string" || val.length < 16 || val.length > 512) return false;
  if (/\s/.test(val)) return false;
  if (val.startsWith("[REDACTED:")) return false;
  if (URL_RE.test(val) || PATH_RE.test(val) || ENV_REF_RE.test(val)) return false;
  if (PLACEHOLDER_VALUE_RE.test(val)) return false;

  const entropy = shannonEntropy(val);
  if (HEX_RE.test(val)) {
    return entropy >= 3.3;
  }

  let classes = 0;
  if (/[a-z]/.test(val)) classes++;
  if (/[A-Z]/.test(val)) classes++;
  if (/[0-9]/.test(val)) classes++;

  return classes >= 2 && entropy >= 3.6;
}

/**
 * Computes a one-way truncated SHA-256 fingerprint for audit correlation
 * without ever storing or logging raw secrets.
 */
export function hashSecret(value) {
  const digest = createHash("sha256").update(String(value)).digest("hex").slice(0, 16);
  return `sha256:${digest}`;
}

function makePreview(secret) {
  return secret.length > 10 ? `${secret.slice(0, 4)}…${secret.slice(-3)}` : "***";
}

export const SECRET_RULES = [
  {
    id: "AWS_ACCESS_KEY",
    severity: "critical",
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    id: "AWS_SECRET_ACCESS_KEY",
    severity: "critical",
    pattern:
      /(\b(?:aws[_-]?secret(?:[_-]?access)?[_-]?key|secret[_-]?access[_-]?key|secretAccessKey)\b\\?["']?\s*[:=]\s*\\?["']?)([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi,
    valueGroup: 2,
    prefixGroup: 1,
    validate: (val) => shannonEntropy(val) >= 3.3,
  },
  {
    id: "GITHUB_TOKEN",
    severity: "critical",
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,255}\b/g,
  },
  {
    id: "GITHUB_FINE_GRAINED_PAT",
    severity: "critical",
    pattern: /\bgithub_pat_[A-Za-z0-9_]{22,255}\b/g,
  },
  {
    id: "GITLAB_PAT",
    severity: "critical",
    pattern: /\bgl(?:pat|oas|dt|rt|cbt)-[A-Za-z0-9_-]{20,100}\b/g,
  },
  {
    id: "ATLASSIAN_API_TOKEN",
    severity: "critical",
    pattern: /\bAT[A-Z]TT3x[A-Za-z0-9_=-]{20,256}(?![A-Za-z0-9_=-])/g,
  },
  {
    id: "GEMINI_API_KEY",
    severity: "critical",
    pattern:
      /(\b(?:gemini[_-]?(?:api[_-]?)?key|google[_-]?ai[_-]?(?:api[_-]?)?key|geminiApiKey)\b\\?["']?\s*[:=]\s*\\?["']?)(AIza[0-9A-Za-z_-]{35})\b/gi,
    valueGroup: 2,
    prefixGroup: 1,
  },
  {
    id: "GCP_API_KEY",
    severity: "critical",
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    id: "MISTRAL_API_KEY",
    severity: "critical",
    pattern:
      /(\b(?:mistral[_-]?(?:api[_-]?)?key|mistralApiKey)\b\\?["']?\s*[:=]\s*\\?["']?)([A-Za-z0-9]{32})(?![A-Za-z0-9])/gi,
    valueGroup: 2,
    prefixGroup: 1,
    validate: (val) => isHighEntropySecretValue(val),
  },
  {
    id: "NPM_TOKEN",
    severity: "critical",
    pattern: /\bnpm_[A-Za-z0-9]{36}\b/g,
  },
  {
    id: "PYPI_TOKEN",
    severity: "critical",
    pattern: /\bpypi-AgE[A-Za-z0-9_-]{40,250}\b/g,
  },
  {
    id: "SLACK_TOKEN",
    severity: "critical",
    pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,200}\b/g,
  },
  {
    id: "SLACK_WEBHOOK",
    severity: "high",
    // Scheme and host are case-insensitive, so `HTTPS://HOOKS.SLACK.COM/...` is the same webhook.
    pattern: /[Hh][Tt][Tt][Pp][Ss]:\/\/[Hh][Oo][Oo][Kk][Ss]\.[Ss][Ll][Aa][Cc][Kk]\.[Cc][Oo][Mm]\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/g,
  },
  {
    id: "STRIPE_SECRET_KEY",
    severity: "critical",
    pattern: /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,120}\b/g,
  },
  {
    id: "ANTHROPIC_API_KEY",
    severity: "critical",
    pattern: /\bsk-ant-[A-Za-z0-9_-]{20,160}\b/g,
  },
  {
    id: "OPENROUTER_API_KEY",
    severity: "critical",
    pattern: /\bsk-or-v1-[0-9a-fA-F]{64}\b/g,
  },
  {
    id: "OPENAI_API_KEY",
    severity: "critical",
    pattern: /\bsk-(?!ant-|or-v1-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,160}\b/g,
  },
  {
    id: "GROQ_API_KEY",
    severity: "critical",
    pattern: /\bgsk_[A-Za-z0-9]{48,64}\b/g,
  },
  {
    id: "HUGGINGFACE_TOKEN",
    severity: "critical",
    pattern: /\bhf_[A-Za-z0-9]{30,64}\b/g,
  },
  {
    id: "PERPLEXITY_API_KEY",
    severity: "critical",
    pattern: /\bpplx-[A-Za-z0-9]{40,64}\b/g,
  },
  {
    id: "XAI_API_KEY",
    severity: "critical",
    pattern: /\bxai-[A-Za-z0-9]{40,128}\b/g,
  },
  {
    id: "PRIVATE_KEY_BLOCK",
    severity: "critical",
    pattern:
      /-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP|PKCS8)\s+)*PRIVATE KEY(?:\s+BLOCK)?-----(?:(?:[\r\n]+(?:Proc-Type:[^\r\n]*|DEK-Info:[^\r\n]*|Version:[^\r\n]*|[\t ]*[A-Za-z0-9+/=]{16,}[\t ]*))+(?:[\r\n]+-----END (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP|PKCS8)\s+)*PRIVATE KEY(?:\s+BLOCK)?-----)?|[\t ]+[A-Za-z0-9+/=]{24,})/g,
  },
  {
    id: "DATABASE_URI_CREDENTIALS",
    severity: "critical",
    pattern:
      /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver):\/\/[^:\s"'\\]*:[^@\s"'\\]+@[^\s"'\\<>)\]},;]+/gi,
  },
  {
    id: "HTTP_BASIC_AUTH_URI",
    severity: "critical",
    pattern:
      /\bhttps?:\/\/[^:\s"'\\/@]{1,64}:[^@\s"'\\/]{6,128}@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}(?::\d{1,5})?(?:\/[^\s"'\\<>)\]},;]*)?/gi,
    validate: (match) => {
      const credPart = match.replace(/^https?:\/\//i, "").split("@")[0] || "";
      const colonIdx = credPart.indexOf(":");
      if (colonIdx === -1) return false;
      const pass = credPart.slice(colonIdx + 1);
      return !BASIC_AUTH_PLACEHOLDER_RE.test(pass);
    },
  },
  {
    id: "JWT_TOKEN",
    severity: "high",
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    id: "BEARER_TOKEN",
    severity: "high",
    // HTTP auth schemes are case-insensitive (RFC 9110 section 11.1): `bearer`, `BEARER` too.
    pattern: /\b[Bb][Ee][Aa][Rr][Ee][Rr]\s+[A-Za-z0-9._~+/=-]{20,}(?![A-Za-z0-9._~+/=-])/g,
  },
  {
    id: "HIGH_ENTROPY_SECRET",
    severity: "high",
    entropy: true,
    pattern:
      /((?:(?<=^|[\s"'\\,;{}()[\]._-])(?:api[_-]?key|apikey|api[_-]?secret|client[_-]?secret|secret[_-]?key|access[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?token|signing[_-]?secret|signing[_-]?key|webhook[_-]?secret|encryption[_-]?key|master[_-]?key|password|passwd|pwd|db[_-]?pass(?:word)?|secret|token|credential)|(?<=^|[\s"'\\,;{}()[\]._-]|[a-z])(?:ApiKey|ApiSecret|ClientSecret|SecretKey|AccessKey|AccessToken|AuthToken|RefreshToken|PrivateToken|SigningSecret|SigningKey|WebhookSecret|EncryptionKey|MasterKey|DbPassword))\b\\?["']?\s*[:=]\s*\\?["']?)([^\s"'\\,;{}()[\]]{16,256})/gi,
    valueGroup: 2,
    prefixGroup: 1,
    validate: (val) => isHighEntropySecretValue(val),
  },
];

export const PII_RULES = [
  {
    id: "EMAIL_ADDRESS",
    severity: "medium",
    pii: true,
    pattern: /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b/g,
  },
  {
    id: "CREDIT_CARD",
    severity: "high",
    pii: true,
    pattern:
      /(?<![A-Za-z0-9._/-])(?:(?:4\d{12}(?:\d{3}(?:\d{3})?)?|5[1-5]\d{14}|2(?:2[2-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12}|3[47]\d{13}|6(?:011\d{12}(?:\d{3})?|5\d{14}))|(?:4\d{3}|5[1-5]\d{2}|2(?:2[2-9]\d|[3-6]\d{2}|7[01]\d|720)|6(?:011|5\d{2}))([ -])\d{4}\1\d{4}\1\d{1,4}(?:\1\d{1,3})?|3[47]\d{2}([ -])(?:\d{6}\2\d{5}|\d{4}\2\d{4}\2\d{3}))(?![A-Za-z0-9._/-])/g,
    validate: isValidCreditCard,
  },
  {
    id: "US_SSN",
    severity: "high",
    pii: true,
    pattern:
      /(?<![A-Za-z0-9._/-])(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![A-Za-z0-9._/-])/g,
  },
  {
    id: "IBAN",
    severity: "high",
    pii: true,
    pattern:
      /(?<![A-Za-z0-9._/-])[A-Z]{2}\d{2}(?:[A-Z0-9]{11,30}|(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,4})?)(?![A-Za-z0-9._/-])/g,
    validate: isValidIban,
  },
  {
    id: "PHONE_NUMBER",
    severity: "medium",
    pii: true,
    pattern:
      /(?<![A-Za-z0-9._/+-])(?:\+[1-9]\d{0,2}[\s-]+(?:\(\d{1,4}\)|\d{1,4})(?:[\s-]+\d{2,8}){1,3}|\(\d{3}\)[\s.-]?\d{3}[\s.-]\d{4}|(?:1([\s-]))?\d{3}([\s.-])\d{3}\2\d{4})(?![A-Za-z0-9._/-])/g,
    validate: (match) => {
      const digits = match.replace(/\D/g, "");
      return digits.length >= 10 && digits.length <= 15;
    },
  },
];

const SECRET_RULES_NO_ENTROPY = SECRET_RULES.filter((r) => !r.entropy);
const ALL_RULES = [...SECRET_RULES, ...PII_RULES];
const ALL_RULES_NO_ENTROPY = [...SECRET_RULES_NO_ENTROPY, ...PII_RULES];

function normalizeCustomRules(customRules) {
  if (!Array.isArray(customRules) || customRules.length === 0) return [];
  const out = [];
  for (let i = 0; i < customRules.length; i++) {
    const r = customRules[i];
    if (!r || typeof r !== "object" || typeof r.id !== "string" || !r.id) continue;
    let compiled;
    if (r.pattern instanceof RegExp) {
      compiled = compileSafeRegex(r.pattern.source, r.pattern.flags, { requireGlobal: true });
    } else if (typeof r.pattern === "string") {
      compiled = compileSafeRegex(r.pattern, r.flags ?? "", { requireGlobal: true });
    } else {
      continue;
    }
    out.push({
      id: r.id,
      severity: r.severity || "high",
      pattern: compiled,
      pii: false,
    });
  }
  return out;
}

function normalizeAllowPatterns(allowPatterns) {
  if (!Array.isArray(allowPatterns) || allowPatterns.length === 0) return null;
  const out = [];
  for (let i = 0; i < allowPatterns.length; i++) {
    const entry = allowPatterns[i];
    if (entry instanceof RegExp) {
      out.push(compileSafeRegex(entry.source, entry.flags, { requireGlobal: false }));
    } else if (typeof entry === "string" && entry.length > 0) {
      out.push(compileSafeRegex(entry, "", { requireGlobal: false }));
    }
  }
  return out.length > 0 ? out : null;
}

function isAllowedValue(val, allowRegexes) {
  if (!allowRegexes) return false;
  for (let i = 0; i < allowRegexes.length; i++) {
    if (allowRegexes[i].test(val)) return true;
  }
  return false;
}

function normalizeOptions(options = {}) {
  const {
    redactPii = true,
    pseudonymizePii = false,
    pseudonymizer = null,
    allowEmailDomains = [],
    detectHighEntropy = true,
    skipEnvelope = true,
    skipPaths = null,
    disabledRules = null,
    customRules = null,
    allowPatterns = null,
    detectObfuscation = true,
  } = options;

  let allowedDomains = null;
  if (allowEmailDomains && allowEmailDomains.length > 0) {
    allowedDomains = new Set();
    for (const d of allowEmailDomains) {
      const cleaned = String(d).trim().toLowerCase().replace(/^@/, "");
      if (cleaned) allowedDomains.add(cleaned);
    }
    if (allowedDomains.size === 0) allowedDomains = null;
  }

  let skipPathSet = null;
  if (skipPaths) {
    skipPathSet = skipPaths instanceof Set ? skipPaths : new Set(skipPaths);
    if (skipPathSet.size === 0) skipPathSet = null;
  }

  let disabledSet = null;
  if (disabledRules) {
    disabledSet = disabledRules instanceof Set ? disabledRules : new Set(disabledRules);
    if (disabledSet.size === 0) disabledSet = null;
  }

  let baseRules;
  if (redactPii) {
    baseRules = detectHighEntropy ? ALL_RULES : ALL_RULES_NO_ENTROPY;
  } else {
    baseRules = detectHighEntropy ? SECRET_RULES : SECRET_RULES_NO_ENTROPY;
  }

  const compiledCustom = normalizeCustomRules(customRules);
  let rules = baseRules;
  if (disabledSet || compiledCustom.length > 0) {
    rules = disabledSet ? baseRules.filter((r) => !disabledSet.has(r.id)) : [...baseRules];
    for (let i = 0; i < compiledCustom.length; i++) {
      if (!disabledSet || !disabledSet.has(compiledCustom[i].id)) {
        rules.push(compiledCustom[i]);
      }
    }
  }

  const allowRegexes = normalizeAllowPatterns(allowPatterns);

  const activePseudonymizer =
    redactPii && pseudonymizer && typeof pseudonymizer.pseudonymize === "function"
      ? pseudonymizer
      : redactPii && pseudonymizePii
        ? createPiiPseudonymizer()
        : null;

  return {
    rules,
    // Encoded, reversed, spaced-out and split views look for secrets only: PII rules on decoded
    // or reversed text would turn ordinary numbers into phone numbers. The Unicode view (full-width
    // digits, lookalikes) uses every active rule.
    secretRules: rules.filter((r) => !r.pii),
    hasCustomRules: compiledCustom.length > 0,
    allowedDomains,
    detectHighEntropy,
    skipEnvelope,
    skipPathSet,
    disabledSet,
    allowRegexes,
    pseudonymizer: activePseudonymizer,
    detectObfuscation: detectObfuscation !== false,
    // One decode budget per redactText / redactPayload call (see OBFUSCATION_LIMITS), and one
    // budget of split-secret window characters per redactPayload call.
    decodeBudget: createDecodeBudget(),
    splitBudget: { remaining: SPLIT_SCAN_BUDGET },
  };
}

/**
 * Whether a regex match is a real finding: allowlisted email domains, the rule's validator and
 * `allowPatterns`. Shared by the plain pass and the de-obfuscation views so both decide alike.
 */
function acceptMatch(rule, match, secretVal, normalized) {
  if (typeof secretVal !== "string" || secretVal.length === 0) return false;
  if (rule.id === "EMAIL_ADDRESS" && normalized.allowedDomains) {
    const domain = match.split("@")[1]?.toLowerCase();
    if (domain && normalized.allowedDomains.has(domain)) return false;
  }
  if (rule.validate && !rule.validate(secretVal)) return false;
  if (isAllowedValue(secretVal, normalized.allowRegexes)) return false;
  return true;
}

// Same-length mask for matches already taken in a view, so later rules cannot match them again
// and offsets stay valid. A control character: not a word, token or whitespace character.
const VIEW_MASK = "\u0001";
// Decoded views shorter than this cannot hold a built-in secret (the shortest match is a
// credential URI such as `amqp://:x@h`, 11 characters), so they are not scanned. With custom
// rules, whose minimum length is unknown, the decoder's own minimum applies.
const MIN_SECRET_VIEW_CHARS = 11;
const DECODED_VIEW_SEPARATOR = "\n\u0000\n";

// Boundary placed around a split-secret window: a space, which every token class excludes and
// every keyed rule accepts before a key name, so a match neither runs past it nor is blocked by it.
const WINDOW_EDGE = " ";

/**
 * Runs `rules` over a view string and returns accepted matches with their value span in view
 * offsets: `{ rule, secretVal, start, end }`. Linear: one pass per rule, as in the plain pass.
 */
function matchRulesInView(view, rules, normalized) {
  const hits = [];
  let work = view;
  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i];
    const regex = rule.pattern;
    regex.lastIndex = 0;
    work = work.replace(regex, (match, ...args) => {
      // replace() passes (match, ...groups, offset, string[, namedGroups]).
      const hasNamed = args.length > 0 && typeof args[args.length - 1] === "object" && args[args.length - 1] !== null;
      const offset = args[args.length - (hasNamed ? 3 : 2)];
      const secretVal = rule.valueGroup ? args[rule.valueGroup - 1] : match;
      const prefix = (rule.prefixGroup ? args[rule.prefixGroup - 1] : "") ?? "";
      if (!acceptMatch(rule, match, secretVal, normalized)) return match;
      const start = offset + prefix.length;
      hits.push({
        rule,
        secretVal,
        start,
        end: start + secretVal.length,
        matchStart: offset,
        matchEnd: offset + match.length,
      });
      return prefix + VIEW_MASK.repeat(match.length - prefix.length);
    });
    regex.lastIndex = 0;
  }
  return hits;
}

/** Whether the rule already matches `text` as written (then the plain pass handles it). */
function plainlyMatches(rule, text, normalized) {
  const regex = rule.pattern;
  regex.lastIndex = 0;
  let found = false;
  text.replace(regex, (match, ...args) => {
    if (found) return match;
    const secretVal = rule.valueGroup ? args[rule.valueGroup - 1] : match;
    if (acceptMatch(rule, match, secretVal, normalized)) found = true;
    return match;
  });
  regex.lastIndex = 0;
  return found;
}

function makeObfuscatedFinding(rule, secretVal, kind, normalized) {
  const pseudonymizer = normalized.pseudonymizer;
  const replacement =
    rule.pii && pseudonymizer ? pseudonymizer.pseudonymize(rule.id, secretVal) : `[REDACTED:${rule.id}]`;
  const finding = {
    ruleId: rule.id,
    severity: rule.severity,
    preview: makePreview(secretVal),
    hash: hashSecret(secretVal),
    obfuscation: kind,
  };
  if (rule.pii && pseudonymizer) finding.token = replacement;
  return { finding, replacement };
}

/** Replaces spans (merged where they overlap; the first span's replacement wins). */
function applySpans(text, spans) {
  spans.sort((a, b) => a.start - b.start || b.end - a.end);
  let out = "";
  let pos = 0;
  let cur = null;
  for (const sp of spans) {
    if (cur && sp.start < cur.end) {
      if (sp.end > cur.end) cur.end = sp.end;
      continue;
    }
    if (cur) {
      out += text.slice(pos, cur.start) + cur.replacement;
      pos = cur.end;
    }
    cur = { ...sp };
  }
  if (cur) out += text.slice(pos, cur.start) + cur.replacement;
  return out + text.slice(cur ? cur.end : pos);
}

/**
 * De-obfuscation pre-pass over one original string: finds secrets (and, in the Unicode view,
 * PII) that only appear once the text is decoded, reversed, collapsed or Unicode-folded, and
 * replaces the whole obfuscated span in the original. Runs before the plain rules so no fragment
 * of an obfuscated secret survives a partial plain match. Matches the plain rules would find as
 * written are left to the plain pass.
 */
function obfuscationPrepass(text, normalized) {
  if (!normalized.detectObfuscation || text.length < OBFUSCATION_LIMITS.minViewLength) return null;
  const spans = [];
  const findings = [];
  const take = (rule, secretVal, start, end, kind) => {
    const { finding, replacement } = makeObfuscatedFinding(rule, secretVal, kind, normalized);
    // The same secret seen through two views (a wrapped block and one of its lines): one
    // finding, redacting the smaller span.
    for (let i = 0; i < findings.length; i++) {
      const f = findings[i];
      const sp = spans[i];
      if (f.ruleId === finding.ruleId && f.hash === finding.hash && start < sp.end && sp.start < end) {
        if (end - start < sp.end - sp.start) {
          spans[i] = { start, end, replacement };
          findings[i] = finding;
        }
        return;
      }
    }
    findings.push(finding);
    spans.push({ start, end, replacement });
  };
  const secretRules = normalized.secretRules;

  if (secretRules.length > 0) {
    // 1. Encoded runs (base64, base64url, hex, \x, percent), nested up to maxDecodeDepth.
    // All decoded views go through one rule scan, joined by a separator no rule can match
    // across (a line break stops every token class; \0 is in no key, prefix or token), so many
    // small views (hex dump lines, wrapped blocks) cost one pass instead of one per view.
    const minView = normalized.hasCustomRules ? 0 : MIN_SECRET_VIEW_CHARS;
    const segs = decodedViews(text, { budget: normalized.decodeBudget }).filter((seg) => seg.text.length >= minView);
    if (segs.length > 0) {
      const offsets = [];
      let joined = "";
      for (const seg of segs) {
        if (joined) joined += DECODED_VIEW_SEPARATOR;
        offsets.push(joined.length);
        joined += seg.text;
      }
      for (const hit of matchRulesInView(joined, secretRules, normalized)) {
        let lo = 0;
        let hi = offsets.length - 1;
        while (lo < hi) {
          const mid = (lo + hi + 1) >> 1;
          if (offsets[mid] <= hit.matchStart) lo = mid;
          else hi = mid - 1;
        }
        const seg = segs[lo];
        if (hit.matchEnd > offsets[lo] + seg.text.length) continue; // never across views
        if (text.slice(seg.start, seg.end).includes(hit.secretVal)) continue; // not hidden
        take(hit.rule, hit.secretVal, seg.start, seg.end, seg.chain);
      }
    }
    // 2. Spaced-out runs.
    for (const sv of spacedOutViews(text)) {
      for (const hit of matchRulesInView(sv.view, secretRules, normalized)) {
        const start = sv.start + 2 * hit.start;
        const end = sv.start + 2 * (hit.end - 1) + 1;
        if (plainlyMatches(hit.rule, text.slice(start, end), normalized)) continue;
        take(hit.rule, hit.secretVal, start, end, "separators");
      }
    }
    // 3. Reversed text (only when a reversed anchor is present, or custom rules are active).
    const reversed =
      normalized.hasCustomRules || REVERSED_SECRET_HINT_RE.test(text) ? reverseString(text) : "";
    for (const hit of reversed ? matchRulesInView(reversed, secretRules, normalized) : []) {
      if (text.includes(hit.secretVal)) continue;
      take(hit.rule, hit.secretVal, text.length - hit.end, text.length - hit.start, "reversed");
    }
  }

  // 4. Unicode view: zero-width/invisible characters, full-width forms, lookalikes.
  for (const uv of buildUnicodeViews(text)) {
    for (const hit of matchRulesInView(uv.view, normalized.rules, normalized)) {
      const [start, end] = uv.toOriginal(hit.start, hit.end);
      if (!uv.changedIn(start, end)) continue;
      if (plainlyMatches(hit.rule, text.slice(start, end), normalized)) continue;
      take(hit.rule, hit.secretVal, start, end, "unicode");
    }
  }

  if (spans.length === 0) return null;
  return { text: applySpans(text, spans), findings };
}

function redactStringInternal(text, normalized, contextKey = null) {
  if (typeof text !== "string" || text.length === 0) {
    return { text, findings: [] };
  }

  const { rules, detectHighEntropy, disabledSet, allowRegexes, pseudonymizer } = normalized;
  const pre = obfuscationPrepass(text, normalized);
  const findings = pre ? pre.findings : [];
  let output = pre ? pre.text : text;

  // Specific structured-field attribution before generic pattern matching (e.g. { gemini_api_key: "AIza..." })
  if (contextKey && !isAllowedValue(output, allowRegexes)) {
    if (
      (!disabledSet || !disabledSet.has("GEMINI_API_KEY")) &&
      GEMINI_KEY_NAME_RE.test(contextKey) &&
      /^AIza[0-9A-Za-z_-]{35}$/.test(output)
    ) {
      findings.push({
        ruleId: "GEMINI_API_KEY",
        severity: "critical",
        preview: makePreview(output),
        hash: hashSecret(output),
      });
      return { text: "[REDACTED:GEMINI_API_KEY]", findings };
    }
    if (
      (!disabledSet || !disabledSet.has("MISTRAL_API_KEY")) &&
      MISTRAL_KEY_NAME_RE.test(contextKey) &&
      /^[A-Za-z0-9]{32}$/.test(output) &&
      isHighEntropySecretValue(output)
    ) {
      findings.push({
        ruleId: "MISTRAL_API_KEY",
        severity: "critical",
        preview: makePreview(output),
        hash: hashSecret(output),
      });
      return { text: "[REDACTED:MISTRAL_API_KEY]", findings };
    }
  }

  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i];
    const regex = rule.pattern;
    regex.lastIndex = 0;

    output = output.replace(regex, (match, ...args) => {
      const secretVal = rule.valueGroup ? args[rule.valueGroup - 1] : match;
      const prefix = rule.prefixGroup ? args[rule.prefixGroup - 1] : "";

      if (!acceptMatch(rule, match, secretVal, normalized)) {
        return match;
      }

      const replacement =
        rule.pii && pseudonymizer
          ? pseudonymizer.pseudonymize(rule.id, secretVal)
          : `[REDACTED:${rule.id}]`;

      const finding = {
        ruleId: rule.id,
        severity: rule.severity,
        preview: makePreview(secretVal),
        hash: hashSecret(secretVal),
      };
      if (rule.pii && pseudonymizer) {
        finding.token = replacement;
      }
      findings.push(finding);
      return `${prefix}${replacement}`;
    });
  }

  // Context-aware structured field checks (e.g. { "aws_secret_access_key": "<40-char>" })
  if (contextKey && !output.includes("[REDACTED:") && !isAllowedValue(output, allowRegexes)) {
    if (
      (!disabledSet || !disabledSet.has("AWS_SECRET_ACCESS_KEY")) &&
      AWS_SECRET_KEY_NAME_RE.test(contextKey) &&
      /^[A-Za-z0-9/+=]{40}$/.test(output) &&
      shannonEntropy(output) >= 3.3
    ) {
      findings.push({
        ruleId: "AWS_SECRET_ACCESS_KEY",
        severity: "critical",
        preview: makePreview(output),
        hash: hashSecret(output),
      });
      output = "[REDACTED:AWS_SECRET_ACCESS_KEY]";
    } else if (
      detectHighEntropy &&
      (!disabledSet || !disabledSet.has("HIGH_ENTROPY_SECRET")) &&
      isSensitiveKeyName(contextKey) &&
      isHighEntropySecretValue(output)
    ) {
      findings.push({
        ruleId: "HIGH_ENTROPY_SECRET",
        severity: "high",
        preview: makePreview(output),
        hash: hashSecret(output),
      });
      output = "[REDACTED:HIGH_ENTROPY_SECRET]";
    }
  }

  return { text: output, findings };
}

// Split-secret windows: a secret split across siblings starts near the end of one field and
// runs into the following ones. For field i the windows are the tail of field i plus the heads
// of fields i+1..k for each k up to SPLIT_MAX_PIECES - 1 further fields, at most
// SPLIT_WINDOW_CHARS long; every window is gated by one cheap anchor regex first. A payload checks
// the first SPLIT_SCAN_BUDGET characters of its sibling strings (counted once per field); past
// that, split detection stops (fail-open; plain and other views keep working). Each field costs
// at most SPLIT_MAX_PIECES windows of SPLIT_WINDOW_CHARS, so the pass stays linear.
const SPLIT_TAIL_CHARS = 256;
const SPLIT_WINDOW_CHARS = 512;
const SPLIT_MAX_PIECES = 8;
const SPLIT_SCAN_BUDGET = 512 * 1024;
const SPLIT_ANCHOR_EDGE = 64;

/** Continuation that looks like part of a credential rather than an ordinary next word. */
function looksLikeTokenContinuation(text) {
  return /\d/.test(text) || (text.length >= 8 && /[a-z]/.test(text) && /[A-Z]/.test(text));
}

/**
 * Finds secrets split across adjacent string siblings of one object or array
 * (`{"a": "sk_live_51N9", "b": "x…"}`, `["AKIA", "IOSF…", "…"]`, `["KEY=", "<value>"]`), on the
 * original values, before each field gets its own redaction (so a first piece that already looks
 * like a token cannot be redacted alone while the rest leaks). Only matches that start in one
 * field and cross into the next count. Where the match could end at several field boundaries
 * (token-shaped pieces glue onto any token-shaped neighbour), the longest match that ends exactly
 * at a field boundary wins.
 *
 * @param values Original string values in container order.
 * @returns `{ spans: Map<index, span[]>, hits: [{ rule, secretVal, first, last }] }` or null.
 */
function findSplitSecrets(values, normalized) {
  const n = values.length;
  if (n < 2 || normalized.secretRules.length === 0) return null;
  const budget = normalized.splitBudget;
  const base = [];
  let total = 0;
  for (const v of values) {
    base.push(total);
    total += v.length;
  }

  // Anchor gate (SECRET_HINT_RE), computed once per field and once per boundary (the last and
  // first SPLIT_ANCHOR_EDGE characters, for anchors split across two fields), instead of once
  // per window.
  const fieldAnchor = new Uint8Array(n);
  const boundaryAnchor = new Uint8Array(n);
  if (!normalized.hasCustomRules) {
    for (let k = 0; k < n; k++) {
      fieldAnchor[k] = SECRET_HINT_RE.test(values[k]) ? 1 : 0;
      if (k + 1 < n) {
        const edge = values[k].slice(-SPLIT_ANCHOR_EDGE) + values[k + 1].slice(0, SPLIT_ANCHOR_EDGE);
        boundaryAnchor[k] = SECRET_HINT_RE.test(edge) ? 1 : 0;
      }
    }
  }
  const windowHasAnchor = (from, to) => {
    for (let k = from; k <= to && k < n; k++) {
      if (fieldAnchor[k] || (k < to && boundaryAnchor[k])) return true;
    }
    return false;
  };

  const taken = [];
  for (let i = 0; i < n - 1; i++) {
    if (budget.remaining <= 0) break;
    const head = values[i];
    // Charged by input characters, once per field, so the budget is what it says: the first
    // SPLIT_SCAN_BUDGET characters of a payload's sibling strings are checked for splits.
    budget.remaining -= head.length;
    if (head.length === 0) continue;
    const tailStart = Math.max(0, head.length - SPLIT_TAIL_CHARS);
    // The window starts with a boundary: field i starts a new token even if the field before it
    // ends in a word character ("deploy" + "sk_live_…").
    const prefix = WINDOW_EDGE + head.slice(tailStart);
    const firstEnd = prefix.length;
    const gOrigin = base[i] + tailStart - 1; // global coordinate of window offset 0
    const pieces = [];
    let len = prefix.length;
    for (let k = i + 1; k < n && k < i + SPLIT_MAX_PIECES && len < SPLIT_WINDOW_CHARS + 1; k++) {
      const room = SPLIT_WINDOW_CHARS + 1 - len;
      const piece = values[k].slice(0, room);
      pieces.push({ k, piece, truncated: piece.length < values[k].length });
      len += piece.length;
      if (piece.length < values[k].length) break;
    }
    if (pieces.length === 0) continue;
    if (!normalized.hasCustomRules && !windowHasAnchor(i, i + pieces.length)) continue;

    let aligned = null;
    let inside = null;
    let win = prefix;
    for (const { k, piece, truncated } of pieces) {
      win += piece;
      const boundary = win.length;
      let hit = null;
      for (const h of matchRulesInView(win + WINDOW_EDGE, normalized.secretRules, normalized)) {
        if (h.matchStart < 1 || h.matchStart >= firstEnd || h.matchEnd <= firstEnd) continue;
        // Trailing-whitespace rules (key blocks) may take the edge itself: end at the boundary.
        if (h.matchEnd > boundary) {
          h.matchEnd = boundary;
          h.end = Math.min(h.end, boundary);
        }
        if (!hit || h.matchStart < hit.matchStart) hit = h;
      }
      if (hit) {
        const isAligned = hit.matchEnd === boundary && !truncated;
        const inFirst = win.slice(hit.matchStart, firstEnd);
        // Field i may already hold a complete token that a neighbour merely continues
        // ("…7890" + "production", "…7890" + "DE89 3704…", a key next to another key). Count that
        // as a split only when the match ends exactly at a field boundary, the continuation looks
        // random, and no continuation field is a secret of its own.
        let accept = true;
        if (plainlyMatches(hit.rule, `${inFirst}${WINDOW_EDGE}`, normalized)) {
          const rest = win.slice(firstEnd, hit.matchEnd);
          accept =
            isAligned &&
            looksLikeTokenContinuation(rest) &&
            !pieces.some(
              (p) => p.k <= k && normalized.secretRules.some((r) => plainlyMatches(r, p.piece, normalized))
            );
        }
        if (accept) {
          if (isAligned) aligned = { hit, k };
          else if (!inside) inside = { hit, k };
        }
      }
    }
    const chosen = aligned ?? inside;
    if (!chosen) continue;
    const { hit } = chosen;
    const gStart = gOrigin + hit.start;
    const gEnd = gOrigin + hit.end;
    if (taken.some((t) => gStart < t.gEnd && t.gStart < gEnd)) continue;
    let last = i;
    while (last + 1 < n && base[last + 1] < gOrigin + hit.matchEnd) last++;
    taken.push({ gStart, gEnd, rule: hit.rule, secretVal: hit.secretVal, first: i, last });
  }
  if (taken.length === 0) return null;

  const spans = new Map();
  for (const t of taken) {
    const replacement = `[REDACTED:${t.rule.id}]`;
    for (let k = t.first; k <= t.last; k++) {
      const s = Math.max(t.gStart, base[k]) - base[k];
      const e = Math.min(t.gEnd, base[k] + values[k].length) - base[k];
      if (e <= s) continue;
      const list = spans.get(k) ?? [];
      list.push({ start: s, end: e, replacement });
      spans.set(k, list);
    }
  }
  return { spans, hits: taken };
}

function splitFinding(hit, paths) {
  const covered = paths.slice(hit.first, hit.last + 1);
  return {
    ruleId: hit.rule.id,
    severity: hit.rule.severity,
    preview: makePreview(hit.secretVal),
    hash: hashSecret(hit.secretVal),
    path: covered[0],
    obfuscation: "split",
    relatedPaths: covered,
  };
}

/**
 * Redacts secrets (and optionally PII) from a string, returning sanitized text and findings.
 */
export function redactText(text, options = {}) {
  if (typeof text !== "string" || text.length === 0) {
    return { text, findings: [] };
  }
  const normalized = normalizeOptions(options);
  return redactStringInternal(text, normalized);
}

/**
 * Recursively sanitizes any JSON-serializable payload (objects, arrays, strings),
 * including object keys, with circular-reference protection and JSON-RPC envelope awareness.
 */
export function redactPayload(value, options = {}) {
  const normalized = normalizeOptions(options);
  const findings = [];
  const ancestors = new WeakSet();
  const isJsonRpcEnvelope =
    normalized.skipEnvelope &&
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    value.jsonrpc === "2.0";

  /**
   * Split-secret detection over the string children of one array (`pathOf(idx)`) or object
   * (`excluded(key)` for envelope/schema keys kept verbatim). Skipped paths never take part.
   */
  function textContentOf(item) {
    return item !== null && typeof item === "object" && !Array.isArray(item) && item.type === "text" && typeof item.text === "string"
      ? item.text
      : null;
  }

  function splitAcross(node, pathOf, excluded) {
    const values = [];
    const indices = [];
    const keys = [];
    if (Array.isArray(node)) {
      for (let idx = 0; idx < node.length; idx++) {
        const item = node[idx];
        // Plain strings, and MCP text content items ({ type: "text", text }), the standard
        // tool-result shape, whose texts are adjacent pieces just like adjacent strings.
        const value = typeof item === "string" ? item : textContentOf(item);
        if (value === null) continue;
        const itemPath = typeof item === "string" ? pathOf(idx) : `${pathOf(idx)}.text`;
        if (normalized.skipPathSet && normalized.skipPathSet.has(itemPath)) continue;
        values.push(value);
        indices.push(idx);
      }
    } else {
      for (const [k, v] of Object.entries(node)) {
        if (typeof v !== "string" || excluded(k)) continue;
        // Skip paths are matched on the raw key, which is what tools.allowSecretFields lists.
        if (normalized.skipPathSet && normalized.skipPathSet.has(pathOf(k))) continue;
        values.push(v);
        keys.push(k);
      }
    }
    if (values.length < 2) return null;
    const found = findSplitSecrets(values, normalized);
    if (!found) return null;
    if (Array.isArray(node)) {
      const spans = new Map();
      for (const [i, list] of found.spans) spans.set(indices[i], list);
      return { spans, hits: found.hits, indices };
    }
    const spansByKey = new Map();
    for (const [i, list] of found.spans) spansByKey.set(keys[i], list);
    return { spansByKey, hits: found.hits, keys };
  }

  function walk(node, path, depth, contextKey) {
    if (depth > DEFAULT_MAX_FRAME_DEPTH) throw frameTooDeepError();
    if (normalized.skipPathSet && path && normalized.skipPathSet.has(path)) {
      return node;
    }

    if (typeof node === "string") {
      const res = redactStringInternal(node, normalized, contextKey);
      for (let i = 0; i < res.findings.length; i++) {
        findings.push({ ...res.findings[i], path });
      }
      return res.text;
    }

    if (node === null || typeof node !== "object") {
      return node;
    }

    if (ancestors.has(node)) {
      return "[Circular]";
    }

    ancestors.add(node);
    try {
      if (Array.isArray(node)) {
        // Secrets split across adjacent string items: found on the originals, applied first.
        const split = normalized.detectObfuscation ? splitAcross(node, (idx) => `${path}[${idx}]`) : null;
        const outArr = node.map((item, idx) => {
          const spans = split?.spans.get(idx);
          let input = item;
          if (spans) input = typeof item === "string" ? applySpans(item, spans) : { ...item, text: applySpans(item.text, spans) };
          return walk(input, `${path}[${idx}]`, depth + 1, null);
        });
        if (split) {
          const paths = split.indices.map((idx) => (typeof node[idx] === "string" ? `${path}[${idx}]` : `${path}[${idx}].text`));
          for (const hit of split.hits) findings.push(splitFinding(hit, paths));
        }
        return outArr;
      }

      const out = {};
      // Secrets split across adjacent string fields: found on the originals, applied first.
      const split = normalized.detectObfuscation
        ? splitAcross(node, (k) => (path ? `${path}.${k}` : k), (k) =>
            (depth === 0 && isJsonRpcEnvelope && JSON_RPC_ENVELOPE_KEYS.has(k)) ||
            (normalized.skipEnvelope && SCHEMA_METADATA_KEYS.has(k) && SAFE_SCHEMA_URI_RE.test(node[k])))
        : null;
      const childPaths = split ? new Map() : null;
      for (const [k, v] of Object.entries(node)) {
        // Preserve JSON-RPC 2.0 top-level envelope metadata (jsonrpc, id, method)
        if (depth === 0 && isJsonRpcEnvelope && JSON_RPC_ENVELOPE_KEYS.has(k)) {
          out[k] = v;
          continue;
        }

        // Preserve verified safe JSON Schema URI/pointer metadata ($schema, $id, $ref)
        if (
          normalized.skipEnvelope &&
          SCHEMA_METADATA_KEYS.has(k) &&
          typeof v === "string" &&
          SAFE_SCHEMA_URI_RE.test(v)
        ) {
          out[k] = v;
          continue;
        }

        // Redact object keys safely (disambiguating collisions if two keys redact identically)
        const keyRes = redactStringInternal(k, normalized, null);
        let outKey = keyRes.text;
        if (keyRes.findings.length > 0) {
          if (Object.prototype.hasOwnProperty.call(out, outKey)) {
            let suffix = 2;
            while (Object.prototype.hasOwnProperty.call(out, `${outKey}#${suffix}`)) {
              suffix++;
            }
            outKey = `${outKey}#${suffix}`;
          }
          const keyPath = path ? `${path}.${outKey}` : outKey;
          for (let i = 0; i < keyRes.findings.length; i++) {
            findings.push({ ...keyRes.findings[i], path: keyPath, inKey: true });
          }
        }

        const childPath = path ? `${path}.${outKey}` : outKey;
        const spans = split?.spansByKey.get(k);
        const sanitizedVal = walk(spans ? applySpans(v, spans) : v, childPath, depth + 1, k);
        if (childPaths) childPaths.set(k, childPath);

        if (outKey === "__proto__") {
          Object.defineProperty(out, outKey, {
            value: sanitizedVal,
            enumerable: true,
            configurable: true,
            writable: true,
          });
        } else {
          out[outKey] = sanitizedVal;
        }
      }
      if (split) {
        const paths = split.keys.map((k) => childPaths.get(k) ?? k);
        for (const hit of split.hits) findings.push(splitFinding(hit, paths));
      }
      return out;
    } finally {
      ancestors.delete(node);
    }
  }

  const sanitized = walk(value, "", 0, null);
  return { sanitized, findings };
}
