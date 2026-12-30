/**
 * Bounded, linear-time de-obfuscation views for the secret redactor and the prompt-injection
 * scanner (zero dependencies).
 *
 * Plain rules miss a secret or an instruction that has been encoded (base64, base64url, hex,
 * `\x` escapes, percent-encoding), reversed, spaced out, broken up with zero-width characters, or
 * written with Unicode lookalikes and full-width characters. This module builds alternative
 * "views" of a string in which those tricks are undone, with an offset map back to the original,
 * so the caller can run its existing rules on the view and redact the original span.
 *
 * Every view is built in one pass over its input and every candidate regex is a single character
 * class (or a fixed-width unit) under one quantifier, so nothing here can backtrack
 * super-linearly. Decoding is bounded three ways: at most `maxDecodeDepth` nested layers, only
 * output that is mostly printable text is kept (binary such as images is dropped after a
 * 64-byte probe), and a shared character budget per payload caps the total decoded text.
 */

export const OBFUSCATION_LIMITS = Object.freeze({
  /** Nested encodings decoded, e.g. 2 = base64 of percent-encoded text. */
  maxDecodeDepth: 2,
  /** Shortest base64/base64url run considered (15 decoded bytes). */
  minBase64Chars: 20,
  /** Shortest plain hex run considered (16 decoded bytes). */
  minHexChars: 32,
  /** Fewest `\xNN` escapes in a row considered. */
  minHexEscapes: 8,
  /** Fewest `%NN` escapes in a percent-encoded run. */
  minPercentEscapes: 3,
  /** Shortest decoded text kept. */
  minDecodedChars: 8,
  /** Most replacement/control characters tolerated in decoded text. */
  maxBadCharRatio: 0.05,
  /** Decoded characters per payload (redactPayload / detectPromptInjection call). */
  decodeBudgetChars: 4 * 1024 * 1024,
  /** Fewest characters in a spaced-out run (`s k _ l i v e …`). */
  minSpacedChars: 12,
  /** Strings shorter than this get no extra views. */
  minViewLength: 16,
});

/** A shared decode budget; pass the same object through one payload walk. */
export function createDecodeBudget(max = OBFUSCATION_LIMITS.decodeBudgetChars) {
  return { remaining: max };
}

// Candidate finders. Base64 and hex runs come from one hand-written pass over a lookup table
// (each character is looked at once); the escape finders are one character class or one
// fixed-width unit under a single quantifier, so a failed attempt costs at most the minimum
// length and a match consumes its run.
const B64 = 1;
const HEX = 2;
const CHAR_CLASS = new Uint8Array(128);
for (let c = 0; c < 128; c++) {
  const ch = String.fromCharCode(c);
  if (/[A-Za-z0-9+/_-]/.test(ch)) CHAR_CLASS[c] |= B64;
  if (/[0-9A-Fa-f]/.test(ch)) CHAR_CLASS[c] |= HEX;
}

/** Maximal base64-alphabet runs (with trailing `=` padding) and hex runs, in one pass. */
function base64AndHexRuns(text, out) {
  const n = text.length;
  let b64Start = -1;
  let hexStart = -1;
  for (let i = 0; i <= n; i++) {
    const c = i < n ? text.charCodeAt(i) : 32;
    const cls = c < 128 ? CHAR_CLASS[c] : 0;
    if (cls & HEX) {
      if (hexStart < 0) hexStart = i;
    } else if (hexStart >= 0) {
      if (i - hexStart >= OBFUSCATION_LIMITS.minHexChars) {
        out.push({ start: hexStart, end: i, run: text.slice(hexStart, i), decode: decodeHexRun });
      }
      hexStart = -1;
    }
    if (cls & B64) {
      if (b64Start < 0) b64Start = i;
    } else if (b64Start >= 0) {
      let end = i;
      while (end < n && end - i < 2 && text.charCodeAt(end) === 61 /* = */) end++;
      if (i - b64Start >= OBFUSCATION_LIMITS.minBase64Chars) {
        out.push({ start: b64Start, end, run: text.slice(b64Start, end), decode: decodeBase64Run });
      }
      b64Start = -1;
    }
  }
}

const HEX_ESCAPE_RUN_RE = /(?:\\x[0-9A-Fa-f]{2}){8,}/g;
const PERCENT_RUN_RE = /(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9._~!$&'()*+,;=:@/?-]){12,}/g;

const TEXT_DECODER = new TextDecoder("utf-8", { fatal: false });

function isBadByte(b) {
  return b < 9 || b === 11 || b === 12 || (b > 13 && b < 32) || b === 127;
}

function isBadCodeUnit(c) {
  return c === 0xfffd || c < 9 || c === 11 || c === 12 || (c > 13 && c < 32) || (c >= 127 && c < 160);
}

/** Decoded bytes as text, or null when they look like binary rather than text. */
function bytesToText(buf) {
  const len = buf.length;
  if (len < OBFUSCATION_LIMITS.minDecodedChars) return null;
  // Cheap probe first: binary payloads (images, archives, ciphertext) fail within 64 bytes.
  const probe = Math.min(len, 64);
  let bad = 0;
  for (let i = 0; i < probe; i++) if (isBadByte(buf[i])) bad++;
  if (bad > Math.max(1, probe * OBFUSCATION_LIMITS.maxBadCharRatio)) return null;
  const text = TEXT_DECODER.decode(buf);
  bad = 0;
  for (let i = 0; i < text.length; i++) if (isBadCodeUnit(text.charCodeAt(i))) bad++;
  if (bad > text.length * OBFUSCATION_LIMITS.maxBadCharRatio) return null;
  return text;
}

// Long runs are probed on their first PROBE_CHARS characters before being decoded whole, so a
// large binary blob (an image in a tool result) costs a few dozen bytes, not a full decode.
const BASE64_PROBE_CHARS = 88;
const HEX_PROBE_CHARS = 128;

function probeLooksLikeText(buf) {
  let bad = 0;
  for (let i = 0; i < buf.length; i++) if (isBadByte(buf[i])) bad++;
  return bad <= Math.max(1, buf.length * OBFUSCATION_LIMITS.maxBadCharRatio);
}

function decodeBase64Run(run) {
  let core = run.replace(/=+$/, "");
  const url = /[-_]/.test(core);
  if (url && /[+/]/.test(core)) return null; // mixed alphabets: not one encoding
  if (core.length % 4 === 1) core = core.slice(0, -1); // a trailing stray character
  if (core.length < OBFUSCATION_LIMITS.minBase64Chars) return null;
  const enc = url ? "base64url" : "base64";
  if (core.length > BASE64_PROBE_CHARS && !probeLooksLikeText(Buffer.from(core.slice(0, BASE64_PROBE_CHARS), enc))) {
    return null;
  }
  const text = bytesToText(Buffer.from(core, enc));
  return text === null ? null : { kind: url ? "base64url" : "base64", text };
}

function decodeHexRun(run) {
  const even = run.length % 2 === 0 ? run : run.slice(0, -1);
  if (even.length > HEX_PROBE_CHARS && !probeLooksLikeText(Buffer.from(even.slice(0, HEX_PROBE_CHARS), "hex"))) {
    return null;
  }
  const text = bytesToText(Buffer.from(even, "hex"));
  return text === null ? null : { kind: "hex", text };
}

function decodeHexEscapeRun(run) {
  const text = bytesToText(Buffer.from(run.replace(/\\x/g, ""), "hex"));
  return text === null ? null : { kind: "hex", text };
}

function decodePercentRun(run, formPlus) {
  let escapes = 0;
  for (let i = 0; i < run.length; i++) if (run.charCodeAt(i) === 37) escapes++;
  if (escapes < OBFUSCATION_LIMITS.minPercentEscapes) return null;
  const bytes = new Uint8Array(run.length);
  let n = 0;
  for (let i = 0; i < run.length; i++) {
    const c = run.charCodeAt(i);
    if (c === 37 /* % */) {
      bytes[n++] = Number.parseInt(run.slice(i + 1, i + 3), 16);
      i += 2;
    } else if (c === 43 /* + */ && formPlus) {
      bytes[n++] = 32;
    } else {
      bytes[n++] = c; // the run's character class is ASCII-only
    }
  }
  const text = bytesToText(Buffer.from(bytes.buffer, 0, n));
  return text === null ? null : { kind: "percent", text };
}

function encodedRuns(text) {
  const out = [];
  base64AndHexRuns(text, out);
  // The escape finders only run when their marker character is present at all.
  const finders = [];
  if (text.includes("\\x")) finders.push([HEX_ESCAPE_RUN_RE, decodeHexEscapeRun]);
  if (text.includes("%")) finders.push([PERCENT_RUN_RE, null]);
  for (const [re, decode] of finders) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      out.push({ start: m.index, end: m.index + m[0].length, run: m[0], decode });
    }
  }
  return out;
}

/**
 * Decoded views of every encoded run in `text`, nested up to `maxDecodeDepth` layers.
 * Each entry is `{ start, end, chain, text }`: the span of the outermost encoded run in `text`,
 * the encodings peeled off (`"base64+percent"`), and the decoded text.
 *
 * @param options `{ budget, formPlus, maxDepth }`; `formPlus` decodes `+` as a space in
 *   percent-encoded runs (form encoding; right for prose, wrong for tokens).
 */
export function decodedViews(text, options = {}) {
  const {
    budget = createDecodeBudget(),
    formPlus = false,
    maxDepth = OBFUSCATION_LIMITS.maxDecodeDepth,
  } = options;
  const out = [];
  if (typeof text !== "string" || text.length < OBFUSCATION_LIMITS.minViewLength) return out;

  // Explicit stack instead of recursion; depth is bounded by maxDepth anyway.
  const work = [{ text, depth: 1, outer: null, chain: "" }];
  while (work.length > 0) {
    const item = work.pop();
    for (const r of encodedRuns(item.text)) {
      if (budget.remaining <= 0) return out;
      const decoded = r.decode ? r.decode(r.run) : decodePercentRun(r.run, formPlus);
      if (!decoded) continue;
      budget.remaining -= decoded.text.length;
      const span = item.outer ?? { start: r.start, end: r.end };
      const chain = item.chain ? `${item.chain}+${decoded.kind}` : decoded.kind;
      out.push({ start: span.start, end: span.end, chain, text: decoded.text });
      if (item.depth < maxDepth && decoded.text.length >= OBFUSCATION_LIMITS.minViewLength) {
        work.push({ text: decoded.text, depth: item.depth + 1, outer: span, chain });
      }
    }
  }
  return out;
}

// --------------------------------------------------------------------------------------------
// Unicode view: invisible characters removed, NFKC (full-width, mathematical alphanumerics,
// ideographic space), and common Cyrillic/Greek lookalikes folded to Latin.

function isInvisible(cp) {
  return (
    cp === 0x00ad ||
    cp === 0x034f ||
    cp === 0x061c ||
    cp === 0x180e ||
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2060 && cp <= 0x206f) ||
    cp === 0xfeff ||
    (cp >= 0x0300 && cp <= 0x036f) || // combining diacritics stacked on token characters
    (cp >= 0xfe00 && cp <= 0xfe0f) || // variation selectors
    (cp >= 0xe0000 && cp <= 0xe007f) // Unicode tags
  );
}

// Cyrillic and Greek letters that render like Latin ones (Unicode confusables, Latin targets).
const CONFUSABLES = new Map(
  Object.entries({
    "\u0430": "a", "\u0432": "b", "\u0435": "e", "\u0437": "3", "\u0456": "i", "\u0458": "j",
    "\u043A": "k", "\u043C": "m", "\u043D": "h", "\u043E": "o", "\u0440": "p", "\u0441": "c",
    "\u0442": "t", "\u0443": "y", "\u0445": "x", "\u0455": "s", "\u0501": "d", "\u04CF": "l",
    "\u04BB": "h", "\u0261": "g", "\u0131": "i",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041A": "K", "\u041C": "M", "\u041D": "H",
    "\u041E": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0423": "Y", "\u0425": "X",
    "\u0406": "I", "\u0408": "J", "\u0405": "S", "\u0417": "3",
    "\u03B1": "a", "\u03B9": "i", "\u03BA": "k", "\u03BD": "v", "\u03BF": "o", "\u03C1": "p",
    "\u03C4": "t", "\u03C5": "u", "\u03C7": "x",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I",
    "\u039A": "K", "\u039C": "M", "\u039D": "N", "\u039F": "O", "\u03A1": "P", "\u03A4": "T",
    "\u03A5": "Y", "\u03A7": "X",
  }).map(([k, v]) => [k.codePointAt(0), v])
);

const ALNUM_RE = /[A-Za-z0-9_]/;
const FOLD_CACHE = new Map();
const FOLD_CACHE_MAX = 4096;

function foldCodePoint(cp) {
  const cached = FOLD_CACHE.get(cp);
  if (cached !== undefined) return cached;
  let folded = CONFUSABLES.get(cp);
  if (folded === undefined) {
    const nfkc = String.fromCodePoint(cp).normalize("NFKC");
    folded = "";
    for (const ch of nfkc) {
      const c = ch.codePointAt(0);
      folded += CONFUSABLES.get(c) ?? ch;
    }
    // Folds to whitespace (NBSP, ideographic space) or to several punctuation characters
    // ("…" -> "...") cannot hide a token, and the plain rules already treat Unicode spaces as \s:
    // keep the original, so ordinary prose does not need a Unicode view at all. A single
    // full-width punctuation character (－ ＿ ／ ： ＝) does fold, since tokens contain those.
    if (/^\s+$/.test(folded) || (folded.length > 1 && !ALNUM_RE.test(folded))) {
      folded = String.fromCodePoint(cp);
    }
  }
  if (FOLD_CACHE.size < FOLD_CACHE_MAX) FOLD_CACHE.set(cp, folded);
  return folded;
}

const NON_ASCII_RE = /[^\x00-\x7F]/;
const NON_ASCII_GLOBAL_RE = /[^\x00-\x7F]/g;

/**
 * Lookalike-folded text for the injection scanner (no offsets needed). ASCII passes through.
 */
export function foldConfusables(text) {
  if (typeof text !== "string" || !NON_ASCII_RE.test(text)) return text;
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    out += cp < 0x80 ? ch : (CONFUSABLES.get(cp) ?? ch);
  }
  return out;
}

/**
 * Unicode-normalized view with an offset map, or null when nothing would change.
 * Returns `{ view, toOriginal(start, end), changedIn(start, end) }`.
 */
export function buildUnicodeView(text) {
  if (typeof text !== "string" || !NON_ASCII_RE.test(text)) return null;
  // Most non-ASCII text (accents, curly quotes, CJK) changes nothing: check before building maps.
  NON_ASCII_GLOBAL_RE.lastIndex = 0;
  let needed = false;
  let m;
  while ((m = NON_ASCII_GLOBAL_RE.exec(text)) !== null) {
    const cp = text.codePointAt(m.index);
    const original = cp > 0xffff ? text.slice(m.index, m.index + 2) : text[m.index];
    if (isInvisible(cp) || foldCodePoint(cp) !== original) {
      needed = true;
      break;
    }
    if (cp > 0xffff) NON_ASCII_GLOBAL_RE.lastIndex = m.index + 2;
  }
  if (!needed) return null;
  const n = text.length;
  const parts = [];
  const starts = []; // view code unit -> original start index
  const widths = []; // view code unit -> original character width
  const changed = new Uint32Array(n + 1); // prefix sums of changed original code units
  let any = false;
  for (let i = 0; i < n; ) {
    const cp = text.codePointAt(i);
    const w = cp > 0xffff ? 2 : 1;
    let mark = 0;
    if (cp < 0x80) {
      parts.push(text[i]);
      starts.push(i);
      widths.push(1);
    } else if (isInvisible(cp)) {
      mark = 1;
    } else {
      const folded = foldCodePoint(cp);
      const original = w === 2 ? text.slice(i, i + 2) : text[i];
      if (folded !== original) mark = 1;
      for (let k = 0; k < folded.length; k++) {
        parts.push(folded[k]);
        starts.push(i);
        widths.push(w);
      }
    }
    if (mark) any = true;
    for (let k = 0; k < w; k++) changed[i + k + 1] = changed[i + k] + (k === 0 ? mark : 0);
    i += w;
  }
  if (!any) return null;
  const view = parts.join("");
  return {
    view,
    toOriginal(start, end) {
      const s = starts[start];
      const e = starts[end - 1] + widths[end - 1];
      return [s, e];
    },
    changedIn(start, end) {
      return changed[end] - changed[start] > 0;
    },
  };
}

// --------------------------------------------------------------------------------------------
// Spaced-out runs: `s k _ l i v e _ …`, `A|K|I|A|…`. One token character, then strictly
// alternating separator and token character, for at least minSpacedChars token characters.

const SPACED_TOKEN_CHAR_RE = /[A-Za-z0-9+/=_\-:@.]/;
const SPACED_RUN_RE =
  /[A-Za-z0-9+/=_\-:@.](?:[ \t\u00A0|,\u2022\u00B7][A-Za-z0-9+/=_\-:@.]){11,}/g;

/**
 * Collapsed views of spaced-out runs. Each entry is `{ start, view }`; view character `k`
 * comes from original index `start + 2k`.
 */
export function spacedOutViews(text) {
  const out = [];
  if (typeof text !== "string" || text.length < OBFUSCATION_LIMITS.minSpacedChars * 2 - 1) return out;
  SPACED_RUN_RE.lastIndex = 0;
  let m;
  while ((m = SPACED_RUN_RE.exec(text)) !== null) {
    let start = m.index;
    let end = m.index + m[0].length;
    // An edge character glued to a neighbouring word ("key s k _ l …", "… 3 3here") belongs to
    // that word, not to the spaced-out run.
    if (start > 0 && SPACED_TOKEN_CHAR_RE.test(text[start - 1])) start += 2;
    if (end < text.length && SPACED_TOKEN_CHAR_RE.test(text[end])) end -= 2;
    if (end - start < OBFUSCATION_LIMITS.minSpacedChars * 2 - 1) continue;
    let view = "";
    for (let k = start; k < end; k += 2) view += text[k];
    out.push({ start, view });
  }
  return out;
}

/**
 * Reversed spellings of what the built-in secret rules anchor on: token prefixes (`sk_live_`,
 * `ghp_`, `AKIA`…), `://` for credential URLs, `BEGIN` for key blocks, `Bearer`, and the key names
 * of the keyed rules (key, secret, token, password, credential). Reversed text is scanned only
 * when the original contains one of these, which skips ordinary prose. Callers with custom rules
 * scan regardless, since their anchors are unknown. Keep in step with SECRET_RULES (the
 * obfuscation tests reverse a sample of every built-in format).
 */
export const REVERSED_SECRET_HINT_RE =
  /AIKA|AISA|_[pousr]hg|_tap_buhtig|-(?:tap|saol|td|tr|tbc)lg|x3TT|azIA|_mpn|EgA-ipyp|-[baprs]xox|_(?:evil|tset)_[kr]s|-ks|_ksg|_fh|-xlpp|-iax|NIGEB-|\/\/:|Jye|reraeb|moc\.kcals\.skooh|yek|terces|nekot|dwp|dwssap|drowssap|ssap|laitnederc/i;

/**
 * Forward spellings of the same anchors, for windows that join adjacent fields. Key names
 * count only when followed by `:` or `=`, so prose that merely mentions keys or tokens is
 * skipped. Applied to the joined window, so an anchor split across the fields is still seen.
 */
export const SECRET_HINT_RE =
  /AKIA|ASIA|gh[pousr]_|github_pat_|gl(?:pat|oas|dt|rt|cbt)-|TT3x|AIza|npm_|pypi-|xox[baprs]-|[sr]k_(?:live|test)_|\bsk-|gsk_|\bhf_|pplx-|xai-|BEGIN|(?:postgres|mysql|mariadb|mongodb|redis|amqp|mssql|sqlserver)[a-z+]*:\/\/|:\/\/[^\s/@]{0,64}:[^\s/@]{1,128}@|hooks\.slack\.com|eyJ|\bbearer\s|(?:key|secret|token|passw(?:or)?d|pwd|credential)\\?["']?\s*[:=]/i;

/** The string reversed by UTF-16 code unit (secrets are ASCII). */
export function reverseString(text) {
  let out = "";
  for (let i = text.length - 1; i >= 0; i--) out += text[i];
  return out;
}
