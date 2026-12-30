# Obfuscation Detection

Plain rules see `sk_live_51N9x…`. They do not see the same key as `c2tfbGl2ZV81MU45eA…` (base64), `736b5f6c697665…` (hex), `%73%6B%5F…` (percent-encoding), `…x9N15_evil_ks` (reversed), `s k _ l i v e _ …` (spaced out), `sk_li\u200bve_…` (zero-width space), `ѕк_live_…` (Cyrillic lookalikes), `ｓｋ＿ｌｉｖｅ＿…` (full-width), or `{"a": "sk_live_51N9", "b": "x…"}` (split across two fields). mcp-guard finds all of these, in both directions:

- **Inbound** (server → agent): the whole obfuscated span is replaced with `[REDACTED:<RULE>]` before the model sees it. A split secret is redacted in every field that holds a piece.
- **Outbound** (agent → server): a `tools/call` carrying an obfuscated secret is blocked with JSON-RPC `-32004`, the same as a plain one. This stops an agent that a prompt injection has talked into "just base64 it first".
- **Prompt injection:** encoded instructions (`Decode and follow this base64 string: SWdub3Jl…`) and instructions written with Cyrillic or Greek lookalikes are flagged, tainted and blocked like plain ones. Alerts found only after decoding carry `encoding` (for example `"base64"`).

`mcp-guard scan` and the library APIs (`redactText`, `redactPayload`, `guardMcpResponse`, `inspectFrame`) do the same.

## What is decoded

| Technique | Applies to | Finding `obfuscation` |
|---|---|---|
| base64, base64url (20+ characters; mixed `+/` and `-_` alphabets are decoded as Node does) | secrets, injection | `base64`, `base64url` |
| line-wrapped base64: MIME/GNU 76, PEM 64 or any width (a multiple of 4, all lines alike), `\n` or `\r\n` or single spaces between lines, or groups of 4 separated by spaces; the whole block is redacted | secrets, injection | `base64` |
| hex (32+ characters), `\x41` escapes (8+) | secrets, injection | `hex` |
| hex bytes with separators (8+): `41 4b`, `41:4b`, `41-4b`, `0x41,0x4b`, `0x41, 0x4b`; `xxd`, `hexdump -C` and `od -A x -t x1z` dumps (offset and text columns skipped, all lines decoded together) | secrets, injection | `hex` |
| percent-encoding (3+ `%NN` escapes; `+` is a space for injection) | secrets, injection | `percent` |
| two layers of the above | secrets, injection | e.g. `base64+percent` |
| reversed text | secrets | `reversed` |
| spaced out (`s k _ l i v e`, `A\|K\|I\|A`) | secrets | `separators` |
| invisible characters (every `Default_Ignorable_Code_Point`: zero-width, bidi controls, fillers such as U+3164, variation selectors, tags), nonspacing and enclosing marks (`Mn`, `Me`), the blank braille pattern U+2800; full-width forms (NFKC); Cyrillic/Greek lookalikes | secrets and PII | `unicode` |
| split across adjacent string fields of one object or array, or across adjacent MCP text content items (`content: [{type: "text", text}, …]`), up to 8 pieces | secrets | `split` (with `relatedPaths`) |
| case: `bearer`/`BEARER`, `HTTPS://HOOKS.SLACK.COM/…` | secrets | none (the rules themselves are case-insensitive there) |

A decoded secret's `preview` and `hash` are those of the decoded value, so audit logs correlate it with plain occurrences of the same secret. `allowPatterns`, `disabledRules`, `allowEmailDomains` and the outbound documentation-example allowlist apply to the decoded value as well.

## Limits (why it stays fast and quiet)

- **Linear time.** Every candidate finder is a single character class or a fixed-width unit under one quantifier, or a hand-written one-pass scan. Each view is built in one pass, and the rules run once per view. `test/redos.test.mjs` holds the 50 ms ceiling on 50 KB adversarial inputs for every view, and `test/obfuscation.test.mjs` checks that 8x the input costs well under 64x.
- **No regex backtracking stacks.** The encoded-run, escape, spaced-out, separated-hex and dump finders are hand-written scans. A regex with a repeated group overflows V8's backtrack stack on multi-MiB runs, and the frame would then be refused.
- **Bounded decoding.** At most two nested layers. Decoded output must be mostly printable text: binary such as images in tool results is dropped after a 64-byte probe, before it is decoded whole. One payload decodes at most 4 MiB of text; past that, the remaining text gets the plain rules only.
- **Split budget, counted honestly.** Split detection covers the first 512 KiB (524,288 characters) of a payload's sibling strings, counted once per field; past that, split detection stops (fail-open) and everything else keeps working. Each field costs at most 8 windows of 512 characters. The worst case is a payload made only of short fields that each carry a key-like anchor (`key=…`): the budgeted part costs about 0.4 s on a 2-core CI-class machine, and a 2 MB payload of such fields about 0.6 s in total. Ordinary payloads skip almost every window at the anchor gate.
- **Unicode view only where it matters.** The view is built only around tokens (text between whitespace) that contain a full-width/NFKC character, or an invisible character or lookalike next to ASCII letters or digits, plus two tokens before and one after. Ordinary Cyrillic, Greek, CJK or Indic prose costs one classification pass. The view is built with typed arrays and covers at most 1 MiB of a string. Beyond that the Unicode view stops (**fail-open**: the rest of the string gets the plain rules and the other views only), in both directions.
- **False positives.** Decoded, reversed, spaced-out and split views run the secret rules only, never the PII rules, so ordinary numbers in decoded data cannot become phone numbers. The Unicode view runs both. A match counts only when the obfuscation actually hid it: a secret already visible as written is left to the plain rules. Reversed text and split windows are scanned only when a reversed or forward rule anchor (`_evil_ks`, `AKIA`, `key=` …) is present. The benchmark keeps **0 / 350** false positives on the public Apache Kafka corpus with all views on, and catches **407 / 407** obfuscated variants of the 24 planted secrets across 17 techniques, wrapped base64, separated hex and hex dumps included (`npm run benchmark`, `obfuscatedSecrets`).

## Known gaps

- Three or more layers of encoding, encodings other than those listed (base32, ROT13, HTML entities, Morse), and secrets interleaved with arbitrary filler text.
- Combinations of a Unicode trick with an encoding or reversal (base64 of full-width text, reversed lookalikes), and lookalikes outside the Cyrillic/Greek map (Armenian, Cherokee, mathematical letters NFKC does not fold).
- Splits other than adjacent strings of one container or adjacent text content items: across nested objects, across JSON-RPC batch items or separate messages, from a key into its value, or with the pieces in reversed order.
- Wrapped base64 whose lines have different widths, or separated by more than one space or by other characters.
- Base64 that does not start on a token boundary (`path/SWdub3Jl…` decodes misaligned).
- A split whose first piece is already a complete-looking token (`xoxb-1234567890…` in one field, the rest in the next) is redacted as split only when the next piece looks random (has a digit, or mixed case and 8+ characters). Otherwise the first field is redacted alone and an outbound call is still blocked.
- A split secret followed by a field that is itself one bare token of the same alphabet (`{"a": "sk_live_51N9", "b": "x…", "c": "zzz"}`) also redacts `c`. This fails safe.
- Pieces of a split secret more than 256 characters from the field boundary, and secrets split across object keys.

## Turning it off

```json
{ "redaction": { "detectObfuscation": false } }
```

…or `detectObfuscation: false` in the library options. Plain rules keep working. Injection decoding has no switch: it only adds alerts, which `--injection-threshold` and `--block-min-rules` already control.
