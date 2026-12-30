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

// Candidate finders. All of them are hand-written single passes over the text (each character
// is looked at a bounded number of times). No regex with a repeated group is used here: V8's
// regexp engine keeps a backtrack entry per repetition and overflows its stack on multi-MiB runs.
const B64 = 1;
const HEX = 2;
const PCT = 4; // characters allowed in a percent-encoded run besides %NN
const ALNUM = 8;
const CHAR_CLASS = new Uint8Array(128);
for (let c = 0; c < 128; c++) {
  const ch = String.fromCharCode(c);
  if (/[A-Za-z0-9+/_-]/.test(ch)) CHAR_CLASS[c] |= B64;
  if (/[0-9A-Fa-f]/.test(ch)) CHAR_CLASS[c] |= HEX;
  if (/[A-Za-z0-9._~!$&'()*+,;=:@/?-]/.test(ch)) CHAR_CLASS[c] |= PCT;
  if (/[A-Za-z0-9]/.test(ch)) CHAR_CLASS[c] |= ALNUM;
}
const cls = (text, i) => {
  const c = text.charCodeAt(i);
  return c < 128 ? CHAR_CLASS[c] : 0;
};
const isHexAt = (text, i) => i < text.length && (cls(text, i) & HEX) !== 0;
const isAlnumAt = (text, i) => i >= 0 && i < text.length && (cls(text, i) & ALNUM) !== 0;

/**
 * Base64 and hex runs in one pass. A base64 run is maximal (plus up to two `=`); runs that are
 * wrapped (pieces separated only by `\n`, `\r\n` or one space, each non-final piece a padding-free
 * multiple of 4 characters: MIME/GNU 76, PEM 64, any width, or groups of 4) are also emitted
 * joined, spanning the whole block, so a secret that crosses a line break is decoded too.
 */
// Maximal runs of the base64 alphabet. A single character class under one greedy quantifier:
// irregexp runs it as a greedy loop without a backtrack entry per character, so it is safe on
// multi-MiB runs, and it skips non-matching text (prose in other scripts) natively.
const BASE64_RUN_RE = /[A-Za-z0-9+/_-]+/g;

function base64AndHexRuns(text, out) {
  const n = text.length;
  // Wrapped-block state, fed one base64 run ("piece") at a time. A piece is
  // [start, coreEnd, end, standalone candidate or null, emitted]. Only a piece that can be a
  // non-final member (an unpadded multiple of 4, 16+ characters or exactly 4) opens a group.
  // Lines inside a block are not also decoded one by one: the block decode covers them.
  let group = null;
  let groupsOfFour = false;
  const emitStandalone = (p) => {
    if (p[3] && !p[4]) {
      out.push(p[3]);
      p[4] = true;
    }
  };
  const emitGroup = (g) => {
    if (g.length < 2) return;
    const run = g.map(([s, , e]) => text.slice(s, e)).join("");
    if (run.length >= OBFUSCATION_LIMITS.minBase64Chars) {
      out.push({ start: g[0][0], end: g[g.length - 1][2], run, decode: decodeBase64Run });
    }
  };
  const flush = () => {
    if (!group) return;
    if (group.length > 1) {
      emitGroup(group);
      const last = group[group.length - 1];
      // A short final line may be the next word of prose, not the end of the block: also try
      // the block without it, and that word on its own.
      if (last[1] - last[0] < group[0][1] - group[0][0]) {
        if (group.length > 2) emitGroup(group.slice(0, -1));
        else emitStandalone(group[0]);
        emitStandalone(last);
      }
    } else {
      emitStandalone(group[0]);
    }
    group = null;
  };
  const canOpen = (p) => {
    const len = p[1] - p[0];
    return p[2] === p[1] && len % 4 === 0 && (len >= 16 || len === 4);
  };
  // Can the piece extend `group`? Two layouts: lines (each non-final line a padding-free multiple
  // of 4, 16+ characters, all of the same width), or groups of exactly 4 separated by single
  // spaces (so a 4-letter word before a token does not start a group). A final piece of length
  // 1 (mod 4) cannot end a block. The gap must be exactly "\n", "\r\n" or " ".
  const canJoin = (p) => {
    const prev = group[group.length - 1];
    const gapLen = p[0] - prev[2];
    const g0 = text.charCodeAt(prev[2]);
    let gap = 0; // 1 = space, 2 = line break
    if (gapLen === 1 && g0 === 32) gap = 1;
    else if ((gapLen === 1 && g0 === 10) || (gapLen === 2 && g0 === 13 && text.charCodeAt(prev[2] + 1) === 10)) gap = 2;
    if (gap === 0) return null;
    const len = prev[1] - prev[0];
    const pieceLen = p[1] - p[0];
    if (prev[2] > prev[1] || pieceLen % 4 === 1) return null;
    const four = group.length === 1 ? len === 4 && gap === 1 && pieceLen <= 4 : groupsOfFour;
    const width = group[0][1] - group[0][0];
    const ok = four ? len === 4 && gap === 1 && pieceLen <= 4 : len % 4 === 0 && len >= 16 && len === width;
    return ok ? { four } : null;
  };
  const onPiece = (p) => {
    if (group) {
      const j = canJoin(p);
      if (j) {
        if (group.length === 1) groupsOfFour = j.four;
        group.push(p);
        return;
      }
      // The previous piece may begin a block of its own (the last word of a line of prose,
      // then the block): retry from it, so each piece is in at most two groups.
      const prev = group[group.length - 1];
      const hadMore = group.length > 1;
      flush();
      if (hadMore && canOpen(prev)) {
        group = [prev];
        groupsOfFour = false;
        const again = canJoin(p);
        if (again) {
          groupsOfFour = again.four;
          group.push(p);
          return;
        }
        flush();
      }
    }
    if (canOpen(p)) {
      group = [p];
      groupsOfFour = false;
    } else {
      emitStandalone(p);
    }
  };

  BASE64_RUN_RE.lastIndex = 0;
  let m;
  while ((m = BASE64_RUN_RE.exec(text)) !== null) {
    const s0 = m.index;
    const ce = s0 + m[0].length;
    // Hex runs lie inside base64 runs (hex digits are a subset of the base64 alphabet).
    let hexStart = -1;
    for (let i = s0; i <= ce; i++) {
      const code = i < ce ? text.charCodeAt(i) : 32;
      const isHex = code < 128 && (CHAR_CLASS[code] & HEX) !== 0;
      if (isHex) {
        if (hexStart < 0) hexStart = i;
      } else if (hexStart >= 0) {
        if (i - hexStart >= OBFUSCATION_LIMITS.minHexChars) {
          out.push({ start: hexStart, end: i, run: text.slice(hexStart, i), decode: decodeHexRun });
        }
        hexStart = -1;
      }
    }
    let end = ce;
    while (end < n && end - ce < 2 && text.charCodeAt(end) === 61 /* = */) end++;
    const standalone =
      ce - s0 >= OBFUSCATION_LIMITS.minBase64Chars
        ? { start: s0, end, run: text.slice(s0, end), decode: decodeBase64Run }
        : null;
    // Pieces of 2+ characters: a block may end in "MA==".
    if (ce - s0 >= 2) onPiece([s0, ce, end, standalone, false]);
    else if (standalone) out.push(standalone);
  }
  flush();
}

/** `\x41\x4b…` runs (8+ escapes). */
function hexEscapeRuns(text, out) {
  let i = text.indexOf("\\x");
  while (i >= 0) {
    let p = i;
    let digits = "";
    while (text.charCodeAt(p) === 92 && text[p + 1] === "x" && isHexAt(text, p + 2) && isHexAt(text, p + 3)) {
      digits += text.slice(p + 2, p + 4);
      p += 4;
    }
    if (digits.length >= OBFUSCATION_LIMITS.minHexEscapes * 2) {
      out.push({ start: i, end: p, run: digits, decode: decodeHexRun });
    }
    i = text.indexOf("\\x", Math.max(p, i + 2));
  }
}

/** Percent-encoded runs: URL characters and %NN, 12+ characters with 3+ escapes. */
function percentRuns(text, out) {
  const n = text.length;
  let start = -1;
  let escapes = 0;
  const close = (end) => {
    if (start >= 0 && end - start >= 12 && escapes >= OBFUSCATION_LIMITS.minPercentEscapes) {
      out.push({ start, end, run: text.slice(start, end), decode: null });
    }
    start = -1;
    escapes = 0;
  };
  for (let i = 0; i < n; i++) {
    if (text.charCodeAt(i) === 37 /* % */) {
      if (isHexAt(text, i + 1) && isHexAt(text, i + 2)) {
        if (start < 0) start = i;
        escapes++;
        i += 2;
        continue;
      }
      close(i);
      continue;
    }
    if (cls(text, i) & PCT) {
      if (start < 0) start = i;
    } else {
      close(i);
    }
  }
  close(n);
}

/**
 * Hex bytes with separators: `41 4b 49`, `41:4b:49`, `41-4b`, `0x41,0x4b`, `0x41, 0x4b` (8+ bytes,
 * each byte exactly two digits, not glued to other letters or digits).
 */
// Two separated hex bytes in a row, somewhere: a bounded pre-check before the full scan.
const SEPARATED_HEX_HINT_RE = /[0-9A-Fa-f]{2}[ :,-] ?(?:0[xX])?[0-9A-Fa-f]{2}[ :,-]/;

function separatedHexRuns(text, out, skip = []) {
  if (!SEPARATED_HEX_HINT_RE.test(text)) return;
  const n = text.length;
  let skipIdx = 0;
  const unitEnd = (p) => {
    if (text[p] === "0" && (text[p + 1] === "x" || text[p + 1] === "X") && isHexAt(text, p + 2) && isHexAt(text, p + 3) && !isAlnumAt(text, p + 4)) {
      return p + 4;
    }
    if (isHexAt(text, p) && isHexAt(text, p + 1) && !isAlnumAt(text, p + 2)) return p + 2;
    return -1;
  };
  let i = 0;
  while (i < n) {
    // Inside a hex dump block already decoded as a whole: skip it.
    while (skipIdx < skip.length && skip[skipIdx].end <= i) skipIdx++;
    if (skipIdx < skip.length && skip[skipIdx].start <= i) {
      i = skip[skipIdx].end;
      continue;
    }
    if (!isHexAt(text, i) || isAlnumAt(text, i - 1)) {
      i++;
      continue;
    }
    let p = i;
    let end = i;
    let digits = "";
    let count = 0;
    for (;;) {
      const ue = unitEnd(p);
      if (ue < 0) break;
      digits += text.slice(ue - 2, ue);
      count++;
      end = ue;
      const c = text[ue];
      if (c === "," && text[ue + 1] === " ") p = ue + 2;
      else if (c === " " || c === ":" || c === "," || c === "-") p = ue + 1;
      else break;
    }
    if (count >= 8) out.push({ start: i, end, run: digits, decode: decodeHexRun });
    i = Math.max(end, i + 1);
  }
}

/**
 * Hex dumps, one block of consecutive lines: `xxd` (`00000000: 414b 4941  AKIA`), `hexdump -C`
 * and `od -A x -t x1z` (`00000000  41 4b 49 41  …  |AKIA|`). The offset column and the text
 * column are skipped; the bytes of all lines are decoded together.
 */
function hexDumpRuns(text, out) {
  const n = text.length;
  let blockStart = -1;
  let blockEnd = -1;
  let digits = "";
  const flush = () => {
    if (blockStart >= 0 && digits.length >= 16) {
      out.push({ start: blockStart, end: blockEnd, run: digits, decode: decodeHexRun });
    }
    blockStart = -1;
    digits = "";
  };
  let lineStart = 0;
  while (lineStart < n) {
    let lineEnd = text.indexOf("\n", lineStart);
    if (lineEnd < 0) lineEnd = n;
    let p = lineStart;
    while (p < lineEnd && isHexAt(text, p)) p++;
    const offsetLen = p - lineStart;
    let lineDigits = "";
    if (offsetLen >= 6 && offsetLen <= 16) {
      const colon = text[p] === ":";
      if (colon) p++;
      while (p < lineEnd) {
        let spaces = 0;
        while (text[p + spaces] === " ") spaces++;
        if (spaces === 0 || spaces > 2) break;
        // xxd: two spaces start the text column; hexdump -C: two spaces mid-line, then "  |".
        if (spaces === 2 && (colon || text[p + 2] === "|")) break;
        const q = p + spaces;
        let e = q;
        while (e < lineEnd && isHexAt(text, e)) e++;
        const len = e - q;
        if (len === 0 || len % 2 !== 0 || len > 8 || (e < lineEnd && text[e] !== " " && text[e] !== "\r")) break;
        lineDigits += text.slice(q, e);
        p = e;
      }
    }
    if (lineDigits.length >= 2) {
      if (blockStart < 0) blockStart = lineStart;
      blockEnd = lineEnd;
      digits += lineDigits;
    } else {
      flush();
    }
    lineStart = lineEnd + 1;
  }
  flush();
}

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
  const hasUrl = /[-_]/.test(core);
  const hasStd = /[+/]/.test(core);
  if (core.length % 4 === 1) core = core.slice(0, -1); // a trailing stray character
  if (core.length < OBFUSCATION_LIMITS.minBase64Chars) return null;
  // Node's base64 decoder accepts both alphabets, even mixed; so do the tools that read it.
  // Probe a short prefix first (12 bytes), then a longer one, before decoding the whole run.
  if (!probeLooksLikeText(Buffer.from(core.slice(0, 16), "base64"))) return null;
  if (core.length > BASE64_PROBE_CHARS && !probeLooksLikeText(Buffer.from(core.slice(0, BASE64_PROBE_CHARS), "base64"))) {
    return null;
  }
  const text = bytesToText(Buffer.from(core, "base64"));
  return text === null ? null : { kind: hasUrl && !hasStd ? "base64url" : "base64", text };
}

function decodeHexRun(run) {
  const even = run.length % 2 === 0 ? run : run.slice(0, -1);
  if (even.length > HEX_PROBE_CHARS && !probeLooksLikeText(Buffer.from(even.slice(0, HEX_PROBE_CHARS), "hex"))) {
    return null;
  }
  const text = bytesToText(Buffer.from(even, "hex"));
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
  // The other finders only run when their marker is present at all.
  const dumps = [];
  if (text.includes("\n")) hexDumpRuns(text, dumps);
  separatedHexRuns(text, out, dumps);
  for (const d of dumps) out.push(d);
  if (text.includes("\\x")) hexEscapeRuns(text, out);
  if (text.includes("%")) percentRuns(text, out);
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

// Dropped from the view: default-ignorable code points (zero-width, bidi controls, fillers such
// as U+3164/U+115F/U+17B4, variation selectors, tags), nonspacing and enclosing marks (combining
// diacritics, U+20E3 keycap) and the blank braille pattern U+2800. Stacked on or between token
// characters they hide a token from the plain rules while rendering as nothing (or as the token).
const STRIP_RE = /^[\p{Default_Ignorable_Code_Point}\p{Mn}\p{Me}\u2800]$/u;

function isInvisible(cp) {
  return STRIP_RE.test(String.fromCodePoint(cp));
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

// Per-code-point class, cached (a 64 KiB table for the BMP, a Map for the rest).
const KEEP = 1;
const STRIP = 2;
const LOOKALIKE = 3; // folded by the confusables map
const NFKC_ASCII = 4; // folds to ASCII token characters (full-width, mathematical alphanumerics)
const SPACE = 5; // Unicode whitespace: a token boundary, as \s is for the plain rules
const BMP_CLASS = new Uint8Array(0x10000);
const ASTRAL_CLASS = new Map();
const WHITE_SPACE_RE = /^\p{White_Space}$/u;

function classOf(cp) {
  let c = cp < 0x10000 ? BMP_CLASS[cp] : (ASTRAL_CLASS.get(cp) ?? 0);
  if (c !== 0) return c;
  const ch = String.fromCodePoint(cp);
  if (cp < 0x80) c = /\s/.test(ch) ? SPACE : KEEP;
  else if (WHITE_SPACE_RE.test(ch)) c = SPACE;
  else if (isInvisible(cp)) c = STRIP;
  else if (CONFUSABLES.has(cp)) c = LOOKALIKE;
  else c = foldCodePoint(cp) !== ch ? NFKC_ASCII : KEEP;
  if (cp < 0x10000) BMP_CLASS[cp] = c;
  else if (ASTRAL_CLASS.size < FOLD_CACHE_MAX) ASTRAL_CLASS.set(cp, c);
  return c;
}

/** Original characters covered by Unicode views per string; beyond this, plain rules only. */
export const MAX_UNICODE_VIEW_CHARS = 1024 * 1024;
const VIEW_CONTEXT_TOKENS_BEFORE = 2;

/**
 * Regions of `text` where a Unicode view can change what the rules see: a token (between
 * whitespace) that has a full-width/NFKC character, or an invisible character or lookalike next
 * to ASCII letters or digits, plus two tokens before it and one after (for key names, `Bearer`).
 * Plain Cyrillic, Greek, CJK or Indic prose has no such token and costs one classification pass.
 */
function unicodeRegions(text) {
  const n = text.length;
  const regions = [];
  const ringStarts = [];
  let tokStart = -1;
  let ascii = false;
  let strip = false;
  let look = false;
  let nfkc = false;
  let extendNext = false;
  const endToken = (end) => {
    if (tokStart < 0) return;
    if (extendNext) {
      regions[regions.length - 1][1] = end;
      extendNext = false;
    }
    if (nfkc || ((strip || look) && ascii)) {
      const back = ringStarts.length > VIEW_CONTEXT_TOKENS_BEFORE ? ringStarts[ringStarts.length - 1 - VIEW_CONTEXT_TOKENS_BEFORE] : ringStarts[0] ?? tokStart;
      const start = Math.min(back, tokStart);
      const last = regions[regions.length - 1];
      if (last && start <= last[1]) last[1] = end;
      else regions.push([start, end]);
      extendNext = true;
    }
    ringStarts.push(tokStart);
    if (ringStarts.length > VIEW_CONTEXT_TOKENS_BEFORE + 1) ringStarts.shift();
    tokStart = -1;
    ascii = strip = look = nfkc = false;
  };
  for (let i = 0; i < n; ) {
    let cp = text.charCodeAt(i);
    let w = 1;
    if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < n) {
      cp = text.codePointAt(i);
      if (cp > 0xffff) w = 2;
    }
    let c;
    if (cp < 0x80) c = cp === 32 || (cp >= 9 && cp <= 13) ? SPACE : KEEP;
    else {
      c = cp < 0x10000 ? BMP_CLASS[cp] : 0;
      if (c === 0) c = classOf(cp);
    }
    if (c === SPACE) {
      endToken(i);
    } else {
      if (tokStart < 0) tokStart = i;
      if (cp < 0x80) {
        if ((cp >= 48 && cp <= 57) || ((cp | 32) >= 97 && (cp | 32) <= 122)) ascii = true;
      } else if (c === STRIP) strip = true;
      else if (c === LOOKALIKE) look = true;
      else if (c === NFKC_ASCII) nfkc = true;
    }
    i += w;
  }
  endToken(n);
  return regions;
}

/**
 * Unicode-normalized views of the regions of `text` that need one (see unicodeRegions), each
 * `{ view, toOriginal(start, end), changedIn(start, end) }` with original offsets. Built with
 * typed arrays; at most MAX_UNICODE_VIEW_CHARS original characters per string.
 */
export function buildUnicodeViews(text) {
  if (typeof text !== "string" || !NON_ASCII_RE.test(text)) return [];
  const views = [];
  let budget = MAX_UNICODE_VIEW_CHARS;
  for (const [rs, re] of unicodeRegions(text)) {
    if (budget <= 0) break;
    const rEnd = Math.min(re, rs + budget);
    budget -= rEnd - rs;
    views.push(buildRegionView(text, rs, rEnd));
  }
  return views.filter(Boolean);
}

function buildRegionView(text, rs, re) {
  const len = re - rs;
  let cap = len + 16;
  let units = new Uint16Array(cap);
  let starts = new Uint32Array(cap);
  let widths = new Uint8Array(cap);
  const changed = new Uint32Array(len + 1); // prefix sums over the region's code units
  let v = 0;
  let any = false;
  const push = (unit, origin, w) => {
    if (v === cap) {
      cap *= 2;
      const u = new Uint16Array(cap);
      u.set(units);
      units = u;
      const st = new Uint32Array(cap);
      st.set(starts);
      starts = st;
      const wd = new Uint8Array(cap);
      wd.set(widths);
      widths = wd;
    }
    units[v] = unit;
    starts[v] = origin;
    widths[v] = w;
    v++;
  };
  for (let i = rs; i < re; ) {
    const cp = text.codePointAt(i);
    const w = cp > 0xffff ? 2 : 1;
    let mark = 0;
    if (cp < 0x80) {
      push(cp, i, 1);
    } else {
      const c = classOf(cp);
      if (c === STRIP) {
        mark = 1;
      } else if (c === LOOKALIKE || c === NFKC_ASCII) {
        const folded = c === LOOKALIKE ? CONFUSABLES.get(cp) : foldCodePoint(cp);
        mark = 1;
        for (let k = 0; k < folded.length; k++) push(folded.charCodeAt(k), i, w);
      } else {
        for (let k = 0; k < w; k++) push(text.charCodeAt(i + k), i, w);
      }
    }
    if (mark) any = true;
    const off = i - rs;
    for (let k = 0; k < w && off + k < len; k++) changed[off + k + 1] = changed[off + k] + (k === 0 ? mark : 0);
    i += w;
  }
  if (!any || v === 0) return null;
  const view = UTF16_DECODER.decode(units.subarray(0, v));
  return {
    view,
    toOriginal(start, end) {
      return [starts[start], starts[end - 1] + widths[end - 1]];
    },
    changedIn(start, end) {
      const a = Math.max(0, start - rs);
      const b = Math.min(len, end - rs);
      return b > a && changed[b] - changed[a] > 0;
    },
  };
}

const UTF16_DECODER = new TextDecoder("utf-16le");

// --------------------------------------------------------------------------------------------
// Spaced-out runs: `s k _ l i v e _ …`, `A|K|I|A|…`. One token character, then strictly
// alternating separator and token character, for at least minSpacedChars token characters.

const SPACED_TOKEN = new Uint8Array(128);
for (const ch of "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-:@.") {
  SPACED_TOKEN[ch.charCodeAt(0)] = 1;
}
// Fixed-length pattern (no repeated group): where a spaced-out run can start.
const SPACED_START_RE = /[A-Za-z0-9+/=_\-:@.][ \t\u00A0|,\u2022\u00B7][A-Za-z0-9+/=_\-:@.][ \t\u00A0|,\u2022\u00B7]/g;
const isSpacedToken = (c) => c < 128 && SPACED_TOKEN[c] === 1;
const isSpacedSeparator = (c) => c === 32 || c === 9 || c === 0xa0 || c === 124 || c === 44 || c === 0x2022 || c === 0xb7;

/**
 * Collapsed views of spaced-out runs. Each entry is `{ start, view }`; view character `k`
 * comes from original index `start + 2k`. A hand-written scan (a regex with a repeated group
 * overflows V8's backtrack stack on multi-MiB runs).
 */
export function spacedOutViews(text) {
  const out = [];
  const minChars = OBFUSCATION_LIMITS.minSpacedChars;
  if (typeof text !== "string" || text.length < minChars * 2 - 1) return out;
  const n = text.length;
  const emit = (runStart, runEnd) => {
    // runStart..runEnd (exclusive) alternates token, separator, …, token.
    let start = runStart;
    let end = runEnd;
    // An edge character glued to a neighbouring word ("key s k _ l …", "… 3 3here") belongs to
    // that word, not to the spaced-out run.
    if (start > 0 && isSpacedToken(text.charCodeAt(start - 1))) start += 2;
    if (end < n && isSpacedToken(text.charCodeAt(end))) end -= 2;
    if (end - start < minChars * 2 - 1) return;
    let view = "";
    for (let k = start; k < end; k += 2) view += text[k];
    out.push({ start, view });
  };
  let i = 0;
  while (i < n) {
    // Jump (natively) to the next "token separator token separator": a run needs at least that.
    SPACED_START_RE.lastIndex = i;
    const next = SPACED_START_RE.exec(text);
    if (!next) break;
    if (next.index > i) {
      i = next.index;
      continue;
    }
    if (!isSpacedToken(text.charCodeAt(i))) {
      i++;
      continue;
    }
    // A run starts at the last token character before the first separator.
    let runStart = i;
    while (i + 1 < n && isSpacedToken(text.charCodeAt(i + 1))) i++;
    runStart = i;
    let runEnd = i + 1;
    while (runEnd + 1 < n && isSpacedSeparator(text.charCodeAt(runEnd)) && isSpacedToken(text.charCodeAt(runEnd + 1))) {
      runEnd += 2;
    }
    if (runEnd - runStart >= minChars * 2 - 1) emit(runStart, runEnd);
    // The last token of this run may start the next word; continue from there.
    i = runEnd > runStart + 1 ? runEnd - 1 : runStart + 1;
    if (i === runStart) i++;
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

// Warm the Unicode property regex and ICU normalization data at load time: their first use
// costs tens of milliseconds, which would otherwise land on the first frame that needs them.
for (const cp of [0x200b, 0x3164, 0x0301, 0x20e3, 0xff41, 0x0430, 0x00a0, 0x1d400]) classOf(cp);
