/**
 * Zero-dependency JSONC (JSON with comments) reading and minimal in-place editing.
 *
 * VS Code's `mcp.json` (and many hand-edited Cursor / Claude configs) are JSONC: `//` and
 * `/* *\/` comments plus trailing commas. Reading them with `JSON.parse` fails, and rewriting
 * them with `JSON.stringify` silently deletes the user's comments. This module:
 *
 * - `stripJsonc(text)`: replaces comments, trailing commas and a leading BOM with spaces *of the
 *   same length* (newlines kept), so the result is plain JSON whose character offsets and
 *   line/column numbers match the original exactly.
 * - `parseJsonc(text)`: `JSON.parse` of the stripped text, plus flags saying what was stripped.
 * - `parseJsoncTree(text)`: a span tree (start/end offsets of every value and member) used to
 *   rewrite single values without touching the rest of the file.
 * - `applyTextEdits(text, edits)`: applies non-overlapping `{ start, end, text }` replacements.
 */

/**
 * Returns `{ json, hasComments, hasTrailingCommas, hasBom }`, where `json` is `text` with every
 * comment, trailing comma and leading BOM blanked out (same length, newlines preserved).
 * Unterminated block comments and strings are left for `JSON.parse` to report.
 */
export function stripJsonc(text) {
  const src = String(text);
  const out = src.split("");
  const comments = [];
  let hasComments = false;
  let hasTrailingCommas = false;
  let hasBom = false;
  let i = 0;
  const n = src.length;
  // Offset of the last comma seen outside strings/comments with only whitespace/comments since.
  let pendingComma = -1;
  // Last significant character outside strings/comments. A comma only counts as "trailing"
  // when it follows a value (`[1,]`), never `[,]`, `{,}` or `[1,,]`, which stay errors.
  let lastSig = "";

  if (src.charCodeAt(0) === 0xfeff) {
    out[0] = " ";
    hasBom = true;
    i = 1;
  }

  const blank = (from, to) => {
    for (let k = from; k < to; k++) {
      if (out[k] !== "\n" && out[k] !== "\r") out[k] = " ";
    }
  };

  while (i < n) {
    const ch = src[i];
    if (ch === '"') {
      pendingComma = -1;
      i++;
      while (i < n && src[i] !== '"') {
        if (src[i] === "\\") i++;
        i++;
      }
      i++;
      lastSig = '"';
      continue;
    }
    if (ch === "/" && src[i + 1] === "/") {
      const start = i;
      while (i < n && src[i] !== "\n" && src[i] !== "\r") i++;
      comments.push(src.slice(start, i));
      blank(start, i);
      hasComments = true;
      continue;
    }
    if (ch === "/" && src[i + 1] === "*") {
      const endIdx = src.indexOf("*/", i + 2);
      if (endIdx === -1) {
        // Unterminated: leave it so JSON.parse reports a syntax error at this position.
        break;
      }
      comments.push(src.slice(i, endIdx + 2));
      blank(i, endIdx + 2);
      i = endIdx + 2;
      hasComments = true;
      continue;
    }
    if (ch === ",") {
      const afterValue = lastSig !== "" && lastSig !== "[" && lastSig !== "{" && lastSig !== "," && lastSig !== ":";
      pendingComma = afterValue ? i : -1;
      lastSig = ",";
      i++;
      continue;
    }
    if (ch === "}" || ch === "]") {
      if (pendingComma !== -1) {
        out[pendingComma] = " ";
        hasTrailingCommas = true;
      }
      pendingComma = -1;
      lastSig = ch;
      i++;
      continue;
    }
    if (ch !== " " && ch !== "\t" && ch !== "\n" && ch !== "\r") {
      pendingComma = -1;
      lastSig = ch;
    }
    i++;
  }

  return { json: out.join(""), hasComments, hasTrailingCommas, hasBom, comments };
}

/** Lists the text of every `//` and block comment in `text`, in order. */
export function listJsoncComments(text) {
  return stripJsonc(text).comments;
}

function lineColumn(text, pos) {
  let line = 1;
  let col = 1;
  for (let k = 0; k < pos && k < text.length; k++) {
    if (text[k] === "\n") {
      line++;
      col = 1;
    } else if (text[k] !== "\r") {
      col++;
    }
  }
  return { line, col };
}

/**
 * A syntax error that says only *where* the problem is. `JSON.parse` messages quote nearby
 * file text, which in an MCP config can be part of an API key, so they are never passed on.
 */
function positionError(text, pos) {
  const { line, col } = lineColumn(text, pos);
  const atEnd = pos >= text.trimEnd().length;
  const err = new SyntaxError(
    `Invalid JSON at line ${line}, column ${col}${atEnd ? " (unexpected end of input)" : ""}`
  );
  err.line = line;
  err.column = col;
  return err;
}

/**
 * Parses JSONC text. Returns `{ value, hasComments, hasTrailingCommas, hasBom }`.
 * Throws a `SyntaxError` (positions refer to the original text) when the text is not JSONC.
 */
export function parseJsonc(text) {
  const stripped = stripJsonc(text);
  let value;
  try {
    value = JSON.parse(stripped.json);
  } catch {
    let pos = stripped.json.length;
    try {
      scanTree(stripped.json);
    } catch (scanErr) {
      if (typeof scanErr?.position === "number") pos = scanErr.position;
    }
    throw positionError(String(text), pos);
  }
  return {
    value,
    hasComments: stripped.hasComments,
    hasTrailingCommas: stripped.hasTrailingCommas,
    hasBom: stripped.hasBom,
  };
}

/**
 * Parses JSONC into a span tree: every node is `{ type, start, end }` with `end` exclusive;
 * objects carry `members: [{ key, keyStart, keyEnd, value }]` and arrays `items`. Offsets refer
 * to the original text. Throws on syntax errors (call `parseJsonc` first for good messages).
 */
export function parseJsoncTree(text) {
  return scanTree(stripJsonc(text).json);
}

const NUMBER_RE = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
const LITERAL_RE = /true|false|null/y;

/** Strict JSON scanner over already-stripped text; throws `{ position }` on the first error. */
function scanTree(s) {
  let i = 0;

  const fail = (at = i) => {
    const err = new SyntaxError(`Unexpected token in JSONC at position ${at}`);
    err.position = at;
    throw err;
  };
  const ws = () => {
    while (i < s.length && (s[i] === " " || s[i] === "\t" || s[i] === "\n" || s[i] === "\r")) i++;
  };
  const parseString = () => {
    const start = i;
    i++;
    while (i < s.length && s[i] !== '"') {
      if (s[i] === "\\") i++;
      i++;
    }
    if (s[i] !== '"') fail();
    i++;
    let value;
    try {
      value = JSON.parse(s.slice(start, i));
    } catch {
      fail(start);
    }
    return { type: "string", start, end: i, value };
  };
  let depth = 0;
  const parseValue = () => {
    ws();
    const start = i;
    // Depth guard: refuse absurd nesting as a syntax error instead of overflowing the stack
    // (MCP configs nest a handful of levels).
    if (s[i] === "{" || s[i] === "[") {
      depth++;
      if (depth > 512) fail();
      try {
        return parseContainer(start);
      } finally {
        depth--;
      }
    }
    return parseContainer(start); // scalars are handled at its end
  };
  const parseContainer = (start) => {
    const ch = s[i];
    if (ch === "{") {
      i++;
      const members = [];
      ws();
      if (s[i] === "}") {
        i++;
        return { type: "object", start, end: i, members };
      }
      for (;;) {
        ws();
        if (s[i] !== '"') fail();
        const keyNode = parseString();
        ws();
        if (s[i] !== ":") fail();
        i++;
        const value = parseValue();
        members.push({ key: keyNode.value, keyStart: keyNode.start, keyEnd: keyNode.end, value });
        ws();
        if (s[i] === ",") {
          i++;
          continue;
        }
        if (s[i] === "}") {
          i++;
          return { type: "object", start, end: i, members };
        }
        fail();
      }
    }
    if (ch === "[") {
      i++;
      const items = [];
      ws();
      if (s[i] === "]") {
        i++;
        return { type: "array", start, end: i, items };
      }
      for (;;) {
        items.push(parseValue());
        ws();
        if (s[i] === ",") {
          i++;
          continue;
        }
        if (s[i] === "]") {
          i++;
          return { type: "array", start, end: i, items };
        }
        fail();
      }
    }
    if (ch === '"') return parseString();
    for (const re of [NUMBER_RE, LITERAL_RE]) {
      re.lastIndex = i;
      const m = re.exec(s);
      if (m) {
        i += m[0].length;
        return { type: "literal", start, end: i };
      }
    }
    return fail();
  };

  const root = parseValue();
  ws();
  if (i !== s.length) fail();
  return root;
}

/**
 * Returns the member of object node `node` named `key` (the last one, as `JSON.parse` keeps
 * the last duplicate), or `null`.
 */
export function findMember(node, key) {
  if (!node || node.type !== "object") return null;
  for (let k = node.members.length - 1; k >= 0; k--) {
    if (node.members[k].key === key) return node.members[k];
  }
  return null;
}

/**
 * Applies `{ start, end, text }` replacements (offsets into the original `text`). Edits must
 * not overlap; they are applied from the end so earlier offsets stay valid.
 */
export function applyTextEdits(text, edits) {
  const sorted = [...edits].sort((a, b) => b.start - a.start);
  let out = text;
  let lastStart = Infinity;
  for (const e of sorted) {
    if (e.end > lastStart) throw new Error("Overlapping JSONC edits.");
    out = out.slice(0, e.start) + e.text + out.slice(e.end);
    lastStart = e.start;
  }
  return out;
}
