/**
 * Grapheme-aware, security-hardened avatar initials formatter.
 * Pure and client-safe (no server-only imports).
 */

export type InitialsOptions = {
  /** Returned when no usable characters remain. Defaults to `"?"`. */
  fallback?: string;
  /**
   * Strip `@domain` before splitting (e.g. `"ops@example.com"` -> `"OP"`).
   * When false (default), `@` acts as a word separator (`"l.bianchi@example.com"` -> `"LB"`, `"@alice"` -> `"AL"`).
   */
  stripEmailDomain?: boolean;
};

const graphemeSegmenter = new Intl.Segmenter(undefined, { granularity: "grapheme" });

/** Bounds regex/scan cost on huge payloads while covering long display names. */
const MAX_INPUT_UNITS = 8192;
/** Bounds prefix passed to Intl.Segmenter per word so Zalgo/ZWJ bombs stay O(1). */
const MAX_SEGMENT_SCAN = 64;
/** Accommodates the longest RGI emoji sequences (e.g. 15-unit ZWJ/flag clusters). */
const MAX_GRAPHEME_UNITS = 16;
/** Prevents iterating through thousands of invisible-only tokens. */
const MAX_SKIPPED_WORDS = 32;

/**
 * Strips C0/C1 controls (preserving tab, LF, CR as whitespace), BiDi override/isolate
 * marks, zero-width space/word-joiner/BOM, and unpaired UTF-16 surrogates.
 * Keeps ZWJ (U+200D), ZWNJ (U+200C), and variation selectors (U+FE0E/U+FE0F)
 * so legitimate emoji clusters remain intact.
 */
// eslint-disable-next-line no-control-regex
const UNSAFE_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u061C\u200B\u200E\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

const INVISIBLE_ONLY = /^(?:\u200C|\u200D|\uFE0E|\uFE0F)+$/;

function safePrefix(text: string, maxUnits: number): string {
  if (text.length <= maxUnits) return text;
  const code = text.charCodeAt(maxUnits - 1);
  const end = code >= 0xd800 && code <= 0xdbff ? maxUnits - 1 : maxUnits;
  return text.slice(0, end);
}

function normalizeSegment(segment: string): string {
  // Strip trailing dangling ZWJs so word 1 cannot visually fuse with word 2.
  const trimmed = segment.replace(/\u200D+$/, "");
  if (!trimmed || INVISIBLE_ONLY.test(trimmed)) return "";
  if (trimmed.length > MAX_GRAPHEME_UNITS) {
    const first = trimmed.codePointAt(0);
    return first === undefined ? "" : String.fromCodePoint(first);
  }
  return trimmed;
}

function takeGraphemes(word: string, count: number): string {
  let out = "";
  let taken = 0;
  for (const { segment } of graphemeSegmenter.segment(safePrefix(word, MAX_SEGMENT_SCAN))) {
    const normalized = normalizeSegment(segment);
    if (!normalized) continue;
    out += normalized;
    if (++taken >= count) break;
  }
  return out;
}

/**
 * Formats 1–2 user-perceived grapheme clusters from a name or email as uppercase initials.
 */
export function formatInitials(text: string | null | undefined, options?: InitialsOptions): string {
  const fallback = options?.fallback ?? "?";
  if (!text) return fallback;

  const cleaned = safePrefix(text, MAX_INPUT_UNITS).replace(UNSAFE_CHARS, "");
  const source = options?.stripEmailDomain ? cleaned.split("@")[0] : cleaned;
  const wordRe = options?.stripEmailDomain ? /[^\s._-]+/g : /[^\s@._-]+/g;

  let firstWord: string | null = null;
  let secondWord: string | null = null;
  let skipped = 0;

  let match: RegExpExecArray | null;
  while ((match = wordRe.exec(source)) !== null) {
    const word = match[0];
    if (!takeGraphemes(word, 1)) {
      skipped++;
      if (skipped >= MAX_SKIPPED_WORDS) break;
      continue;
    }
    if (firstWord === null) {
      firstWord = word;
    } else {
      secondWord = word;
      break;
    }
  }

  if (firstWord === null) return fallback;

  const letters =
    secondWord !== null
      ? `${takeGraphemes(firstWord, 1)}${takeGraphemes(secondWord, 1)}`
      : takeGraphemes(firstWord, 2);
  return letters ? letters.toUpperCase() : fallback;
}
