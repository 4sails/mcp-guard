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
  let hasComments = false;
  let hasTrailingCommas = false;
  let hasBom = false;
  let i = 0;
  const n = src.length;
  // Offset of the last comma seen outside strings/comments with only whitespace/comments since.
  let pendingComma = -1;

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
      continue;
    }
    if (ch === "/" && src[i + 1] === "/") {
      const start = i;
      while (i < n && src[i] !== "\n" && src[i] !== "\r") i++;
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
      blank(i, endIdx + 2);
      i = endIdx + 2;
      hasComments = true;
      continue;
    }
    if (ch === ",") {
      pendingComma = i;
      i++;
      continue;
    }
    if (ch === "}" || ch === "]") {
      if (pendingComma !== -1) {
        out[pendingComma] = " ";
        hasTrailingCommas = true;
      }
      pendingComma = -1;
      i++;
      continue;
    }
    if (ch !== " " && ch !== "\t" && ch !== "\n" && ch !== "\r") {
      pendingComma = -1;
    }
    i++;
  }

  return { json: out.join(""), hasComments, hasTrailingCommas, hasBom };
}

/**
 * Parses JSONC text. Returns `{ value, hasComments, hasTrailingCommas, hasBom }`.
 * Throws a `SyntaxError` (positions refer to the original text) when the text is not JSONC.
 */
export function parseJsonc(text) {
  const stripped = stripJsonc(text);
  return {
    value: JSON.parse(stripped.json),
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
  const s = stripJsonc(text).json;
  let i = 0;

  const fail = () => {
    throw new SyntaxError(`Unexpected token in JSONC at position ${i}`);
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
    return { type: "string", start, end: i, value: JSON.parse(s.slice(start, i)) };
  };
  const parseValue = () => {
    ws();
    const start = i;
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
    const m = /^(?:true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(s.slice(i, i + 64));
    if (!m) fail();
    i += m[0].length;
    return { type: "literal", start, end: i };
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
