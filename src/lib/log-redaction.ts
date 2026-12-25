import type { LoggingSettings } from "./settings";

/**
 * Headers redacted in access logs and WAF audit logs by default.
 * Caddy already redacts Authorization, Proxy-Authorization, Cookie, and Set-Cookie;
 * Ingressi additionally always deletes x402 payment headers.
 */
export const DEFAULT_REDACTED_HEADERS = [
  "Private-Token",
  "Job-Token",
  "Runner-Token",
  "X-Api-Key",
  "X-Csrf-Token",
  "X-Xsrf-Token",
] as const;

/** Query parameter names redacted in logged URIs by default. */
export const DEFAULT_REDACTED_QUERY_PARAMS = [
  "token",
  "access_token",
  "private_token",
  "api_key",
  "password",
] as const;

export const REDACTED_VALUE = "REDACTED";
export const MAX_REDACTED_ITEMS = 128;
export const MAX_REDACTED_NAME_LENGTH = 128;

export const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
export const QUERY_PARAM_RE = /^[^\s=&#/?]+$/;

/**
 * Canonicalizes an HTTP header name the same way Go's
 * net/textproto.CanonicalMIMEHeaderKey does (uppercase first character and each
 * character immediately following `-`, lowercase other ASCII letters).
 *
 * Caddy's log filter encoder performs exact, case-sensitive field lookups
 * against Go's canonicalized header map keys.
 */
export function canonicalizeHeaderName(name: string): string {
  const trimmed = name.trim();
  let upper = true;
  let out = "";
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (ch === "-") {
      out += ch;
      upper = true;
      continue;
    }
    const code = ch.charCodeAt(0);
    if (upper && code >= 97 && code <= 122) {
      out += String.fromCharCode(code - 32);
    } else if (!upper && code >= 65 && code <= 90) {
      out += String.fromCharCode(code + 32);
    } else {
      out += ch;
    }
    upper = false;
  }
  return out;
}

export function isValidRedactedHeaderName(name: string): boolean {
  return name.length >= 1 && name.length <= MAX_REDACTED_NAME_LENGTH && HEADER_NAME_RE.test(name);
}

function hasControlCharacter(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 31 || code === 127) return true;
  }
  return false;
}

export function isValidRedactedQueryParam(name: string): boolean {
  return (
    name.length >= 1 &&
    name.length <= MAX_REDACTED_NAME_LENGTH &&
    !hasControlCharacter(name) &&
    QUERY_PARAM_RE.test(name)
  );
}

/** Trim, canonicalize, drop invalid/empty items, deduplicate, and cap at MAX_REDACTED_ITEMS. */
export function normalizeRedactedHeaders(raw: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    if (out.length >= MAX_REDACTED_ITEMS) break;
    const trimmed = item.trim();
    if (!trimmed || !isValidRedactedHeaderName(trimmed)) continue;
    const canonical = canonicalizeHeaderName(trimmed);
    if (seen.has(canonical)) continue;
    seen.add(canonical);
    out.push(canonical);
  }
  return out;
}

/**
 * Trim, drop invalid/empty items, deduplicate preserving order and case
 * (Caddy's query filter matches parameter names case-sensitively), and cap at
 * MAX_REDACTED_ITEMS.
 */
export function normalizeRedactedQueryParams(raw: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    if (out.length >= MAX_REDACTED_ITEMS) break;
    const trimmed = item.trim();
    if (!trimmed || !isValidRedactedQueryParam(trimmed)) continue;
    if (seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

/** Splits comma- or newline-separated form input into trimmed non-empty tokens. */
export function parseRedactionListInput(raw: string | null | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

/**
 * Resolves the effective header and query-parameter redaction lists.
 * Omitted fields (`undefined`) fall back to the built-in defaults; an explicit
 * empty array (`[]`) opts out of the configurable defaults (Caddy's built-in
 * credential headers and x402 payment headers remain redacted).
 */
export function resolveLoggingRedaction(
  settings: LoggingSettings | null | undefined
): { headers: string[]; queryParams: string[] } {
  const headers = settings?.redacted_headers === undefined
    ? [...DEFAULT_REDACTED_HEADERS]
    : normalizeRedactedHeaders(settings.redacted_headers);
  const queryParams = settings?.redacted_query_params === undefined
    ? [...DEFAULT_REDACTED_QUERY_PARAMS]
    : normalizeRedactedQueryParams(settings.redacted_query_params);
  return { headers, queryParams };
}

export function buildQueryRedactionFilter(queryParams: readonly string[]): Record<string, unknown> {
  return {
    filter: "query",
    actions: queryParams.map((parameter) => ({
      type: "replace",
      parameter,
      value: REDACTED_VALUE,
    })),
  };
}

/**
 * Builds Caddy `filter` encoder `fields` for the `http_access` logger.
 *
 * - `alwaysDeleteHeaders` (e.g. x402 payment headers) are always deleted from
 *   `request>headers>` and cannot be downgraded to `replace` or omitted.
 * - Configured headers are replaced with `REDACTED` in both `request>headers>`
 *   and `resp_headers>`.
 * - Configured query parameters are replaced on BOTH `request>uri` and
 *   top-level `uri` so `caddy-blocker` lines stay redacted and keep matching
 *   `handled request` lines in `src/lib/log-parser.ts`.
 */
export function buildAccessLogFilterFields(
  headers: readonly string[],
  queryParams: readonly string[],
  alwaysDeleteHeaders: readonly string[]
): Record<string, unknown> {
  const fields: Record<string, unknown> = {};
  const deletedLower = new Set<string>();

  for (const rawName of alwaysDeleteHeaders) {
    const canonical = canonicalizeHeaderName(rawName);
    deletedLower.add(canonical.toLowerCase());
    fields[`request>headers>${canonical}`] = { filter: "delete" };
  }

  for (const rawName of normalizeRedactedHeaders(headers)) {
    if (deletedLower.has(rawName.toLowerCase())) continue;
    fields[`request>headers>${rawName}`] = { filter: "replace", value: REDACTED_VALUE };
    fields[`resp_headers>${rawName}`] = { filter: "replace", value: REDACTED_VALUE };
  }

  if (queryParams.length > 0) {
    const queryFilter = buildQueryRedactionFilter(queryParams);
    fields["request>uri"] = queryFilter;
    fields["uri"] = queryFilter;
  }

  return fields;
}
