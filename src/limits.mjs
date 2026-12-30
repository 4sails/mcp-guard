/**
 * Shared structural limits for everything that walks MCP frames (zero dependencies, no imports,
 * so every module can use it without import cycles).
 */

/**
 * Deepest nesting of arrays/objects mcp-guard inspects. Real MCP traffic (JSON-RPC envelope
 * plus tool schemas and results) stays far below this; anything deeper is refused instead of
 * walked, because the recursive walks would otherwise overflow the stack and end the session.
 */
export const DEFAULT_MAX_FRAME_DEPTH = 256;

/** Error thrown by the payload walks when a value nests deeper than the limit. */
export function frameTooDeepError(limit = DEFAULT_MAX_FRAME_DEPTH) {
  const err = new Error(`Payload is nested more than ${limit} levels deep.`);
  err.code = "FRAME_TOO_DEEP";
  return err;
}

/**
 * Returns the maximum `[` / `{` nesting depth of JSON text in one linear pass, ignoring
 * brackets inside strings. Works on unparseable text too and never recurses. Stops counting
 * once `stopAt` is exceeded.
 */
export function measureJsonDepth(text, stopAt = Infinity) {
  const s = String(text);
  let depth = 0;
  let max = 0;
  let inString = false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (inString) {
      if (c === 92) i++; // backslash: skip the escaped character
      else if (c === 34) inString = false;
      continue;
    }
    if (c === 34) inString = true;
    else if (c === 91 || c === 123) {
      depth++;
      if (depth > max) {
        max = depth;
        if (max > stopAt) return max;
      }
    } else if (c === 93 || c === 125) {
      if (depth > 0) depth--;
    }
  }
  return max;
}
