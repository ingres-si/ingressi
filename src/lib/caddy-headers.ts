/**
 * Shared validation, merging, variable resolution, and Caddy handler emission
 * for host-level and per-path HTTP request/response headers (issue #430).
 *
 * Security invariants:
 * - Hop-by-hop and framing headers are refused in both directions; `Host` is
 *   refused in response headers only (allowed on upstream requests).
 * - Duplicate header names (case-insensitive) within the same direction
 *   (including appearing in both `set` and `remove`) are refused.
 * - Control characters and excessively long values are refused both at save
 *   time and again after `{{var.*}}` / `{{secret.*}}` resolution.
 * - Response headers refuse `{http.request.header.*}` / `{http.request.cookie.*}`
 *   and `{{secret.*}}` placeholders so secrets and client cookies can never be
 *   reflected to HTTP clients.
 * - Host-level and per-path headers are merged before emitting Caddy JSON so
 *   per-path response headers always beat host-level response headers despite
 *   Caddy's deferred ResponseWriter execution order (outer runs last).
 * - `{env.*}`, `{file.*}`, and `{system.*}` placeholders are escaped with
 *   escapeHostPlaceholders() on every header value.
 */
import { ApiValidationError } from "./api-errors";
import { escapeHostPlaceholders, isPlainObject } from "./caddy-utils";
import {
  extractVariableReferences,
  hasSecretReferences,
  resolveStringVariables,
  variableRefKey,
  type ResolvedVariableStore,
  type VariableReference,
} from "./config-variables-resolve";

export type HeaderOperations = {
  set?: Record<string, string>;
  remove?: string[];
};

export type ProxyHeadersConfig = {
  request?: HeaderOperations;
  response?: HeaderOperations;
};

const HEADER_NAME_PATTERN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const MAX_HEADERS_PER_DIRECTION = 100;
const MAX_HEADER_NAME_LENGTH = 128;
const MAX_HEADER_VALUE_LENGTH = 8192;

/** Framing, hop-by-hop, and internal Ingressi trust headers forbidden in header rules. */
const PROTECTED_HEADERS = new Set([
  "connection",
  "content-length",
  "keep-alive",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "x-ingressi-forward-auth-proof",
  "x-ingressi-proxy-host-id",
  "x-cpm-forward-auth-proof",
  "x-cpm-proxy-host-id",
  "x-ingressi-gate-token",
]);

/**
 * Placeholders that copy what the client sent: reflecting a request cookie or
 * Authorization header into a response header defeats HttpOnly protections.
 */
const REQUEST_DATA_PLACEHOLDER = /\{http\.request\.(?:header|cookie)s?\./i;

export function hasForbiddenHeaderControlChar(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code === 127 || (code < 32 && code !== 9)) return true;
  }
  return false;
}

function assertHeaderName(raw: unknown, direction: "request" | "response", label: string, seen: Set<string>): string {
  if (typeof raw !== "string") {
    throw new ApiValidationError(`${label}.${direction}: header names must be strings`);
  }
  const name = raw.trim();
  if (!name || !HEADER_NAME_PATTERN.test(name) || name.length > MAX_HEADER_NAME_LENGTH) {
    throw new ApiValidationError(`${label}.${direction}: invalid header name "${raw}"`);
  }
  const folded = name.toLowerCase();
  if (PROTECTED_HEADERS.has(folded) || (direction === "response" && folded === "host")) {
    throw new ApiValidationError(`${label}.${direction}: header "${name}" cannot be set or removed`);
  }
  if (seen.has(folded)) {
    throw new ApiValidationError(`${label}.${direction}: header "${name}" is listed more than once`);
  }
  seen.add(folded);
  return name;
}

function normalizeDirection(raw: unknown, direction: "request" | "response", label: string): HeaderOperations | null {
  if (raw === undefined || raw === null) return null;
  if (!isPlainObject(raw)) {
    throw new ApiValidationError(`${label}.${direction} must be an object with optional set and remove fields`);
  }
  const unknownKey = Object.keys(raw).find((key) => key !== "set" && key !== "remove");
  if (unknownKey) {
    throw new ApiValidationError(`${label}.${direction} contains unknown field "${unknownKey}"`);
  }

  const rawSet = raw.set ?? {};
  const rawRemove = raw.remove ?? [];
  if (!isPlainObject(rawSet)) {
    throw new ApiValidationError(`${label}.${direction}.set must be an object mapping header names to values`);
  }
  if (!Array.isArray(rawRemove)) {
    throw new ApiValidationError(`${label}.${direction}.remove must be a list of header names`);
  }
  const setEntries = Object.entries(rawSet);
  if (setEntries.length + rawRemove.length > MAX_HEADERS_PER_DIRECTION) {
    throw new ApiValidationError(
      `${label}.${direction}: at most ${MAX_HEADERS_PER_DIRECTION} headers can be set or removed`
    );
  }

  const seen = new Set<string>();
  const set: Record<string, string> = {};
  for (const [rawName, rawValue] of setEntries) {
    const name = assertHeaderName(rawName, direction, label, seen);
    if (typeof rawValue !== "string" || hasForbiddenHeaderControlChar(rawValue) || rawValue.length > MAX_HEADER_VALUE_LENGTH) {
      throw new ApiValidationError(`${label}.${direction}.set["${name}"]: invalid header value`);
    }
    if (direction === "response") {
      if (REQUEST_DATA_PLACEHOLDER.test(rawValue)) {
        throw new ApiValidationError(
          `${label}.response.set["${name}"]: response headers cannot copy request headers or cookies`
        );
      }
      if (hasSecretReferences(rawValue)) {
        throw new ApiValidationError(
          `${label}.response.set["${name}"]: secret placeholders are not allowed in response headers`
        );
      }
    }
    set[name] = rawValue.trim();
  }

  const remove = rawRemove.map((rawName) => assertHeaderName(rawName, direction, label, seen));

  if (Object.keys(set).length === 0 && remove.length === 0) return null;
  const result: HeaderOperations = {};
  if (Object.keys(set).length > 0) result.set = set;
  if (remove.length > 0) result.remove = remove;
  return result;
}

/**
 * Strictly validates and normalizes a `ProxyHeadersConfig` from API/UI input.
 * Returns `null` when nullish or empty. Throws `ApiValidationError` otherwise.
 */
export function normalizeProxyHeadersConfig(raw: unknown, label = "headers"): ProxyHeadersConfig | null {
  if (raw === undefined || raw === null) return null;
  if (!isPlainObject(raw)) {
    throw new ApiValidationError(`${label} must be an object with optional request and response fields`);
  }
  const unknownKey = Object.keys(raw).find((key) => key !== "request" && key !== "response");
  if (unknownKey) {
    throw new ApiValidationError(`${label} contains unknown field "${unknownKey}"`);
  }

  const request = normalizeDirection(raw.request, "request", label);
  const response = normalizeDirection(raw.response, "response", label);
  if (!request && !response) return null;

  const result: ProxyHeadersConfig = {};
  if (request) result.request = request;
  if (response) result.response = response;
  return result;
}

/** Lenient reader for stored meta JSON; drops invalid config rather than crashing config builds. */
export function readStoredProxyHeadersConfig(raw: unknown): ProxyHeadersConfig | null {
  if (raw === undefined || raw === null) return null;
  try {
    return normalizeProxyHeadersConfig(raw, "headers");
  } catch (error) {
    console.warn("Ignoring invalid stored proxy headers configuration", error);
    return null;
  }
}

/** Extracts all unique `{{var.*}}` and `{{secret.*}}` references used by header values. */
export function extractHeadersVariableReferences(headers: ProxyHeadersConfig | null | undefined): VariableReference[] {
  if (!headers) return [];
  const seen = new Set<string>();
  const refs: VariableReference[] = [];
  for (const direction of [headers.request, headers.response]) {
    if (!direction?.set) continue;
    for (const value of Object.values(direction.set)) {
      for (const ref of extractVariableReferences(value)) {
        const key = variableRefKey(ref);
        if (seen.has(key)) continue;
        seen.add(key);
        refs.push(ref);
      }
    }
  }
  return refs;
}

/** Returns sorted unique secret names referenced in request headers (response headers forbid secrets). */
export function headersSecretNames(headers: ProxyHeadersConfig | null | undefined): string[] {
  if (!headers) return [];
  const names = new Set<string>();
  for (const direction of [headers.request, headers.response]) {
    if (!direction?.set) continue;
    for (const value of Object.values(direction.set)) {
      for (const ref of extractVariableReferences(value)) {
        if (ref.kind === "secret") names.add(ref.name);
      }
    }
  }
  return [...names].sort();
}

/** True if any header value references a `{{secret.*}}` placeholder. */
export function headersUseSecrets(headers: ProxyHeadersConfig | null | undefined): boolean {
  return headersSecretNames(headers).length > 0;
}

function mergeDirection(
  base: HeaderOperations | undefined,
  override: HeaderOperations | undefined
): HeaderOperations | null {
  if (!base && !override) return null;

  // Map lowercase header name -> canonical { name, value }
  const setMap = new Map<string, { name: string; value: string }>();
  // Map lowercase header name -> canonical name
  const removeMap = new Map<string, string>();

  for (const [name, value] of Object.entries(base?.set ?? {})) {
    setMap.set(name.toLowerCase(), { name, value });
  }
  for (const name of base?.remove ?? []) {
    const folded = name.toLowerCase();
    setMap.delete(folded);
    removeMap.set(folded, name);
  }

  for (const [name, value] of Object.entries(override?.set ?? {})) {
    const folded = name.toLowerCase();
    removeMap.delete(folded);
    setMap.set(folded, { name, value });
  }
  for (const name of override?.remove ?? []) {
    const folded = name.toLowerCase();
    setMap.delete(folded);
    removeMap.set(folded, name);
  }

  if (setMap.size === 0 && removeMap.size === 0) return null;
  const result: HeaderOperations = {};
  if (setMap.size > 0) {
    result.set = Object.fromEntries([...setMap.values()].map(({ name, value }) => [name, value]));
  }
  if (removeMap.size > 0) {
    result.remove = [...removeMap.values()];
  }
  return result;
}

/**
 * Case-insensitively merges host-level and per-path header configs.
 * Per-path `set` overrides host `set` and cancels host `remove`.
 * Per-path `remove` cancels host `set` and unions with host `remove`.
 */
export function mergeProxyHeaders(
  hostHeaders: ProxyHeadersConfig | null | undefined,
  pathHeaders: ProxyHeadersConfig | null | undefined
): ProxyHeadersConfig | null {
  const request = mergeDirection(hostHeaders?.request, pathHeaders?.request);
  const response = mergeDirection(hostHeaders?.response, pathHeaders?.response);
  if (!request && !response) return null;
  const result: ProxyHeadersConfig = {};
  if (request) result.request = request;
  if (response) result.response = response;
  return result;
}

function resolveDirection(
  ops: HeaderOperations | undefined,
  direction: "request" | "response",
  store: ResolvedVariableStore,
  context: string
): HeaderOperations | null {
  if (!ops) return null;
  const allowSecrets = direction === "request";
  const result: HeaderOperations = {};
  if (ops.set && Object.keys(ops.set).length > 0) {
    const resolvedSet: Record<string, string> = {};
    for (const [name, rawValue] of Object.entries(ops.set)) {
      const resolved = resolveStringVariables(rawValue, store, {
        allowSecrets,
        context: `${context} ${direction} header "${name}"`,
      });
      if (hasForbiddenHeaderControlChar(resolved)) {
        throw new ApiValidationError(
          `${context} ${direction} header "${name}": resolved value contains forbidden control characters`
        );
      }
      if (resolved.length > MAX_HEADER_VALUE_LENGTH) {
        throw new ApiValidationError(
          `${context} ${direction} header "${name}": resolved value exceeds ${MAX_HEADER_VALUE_LENGTH} characters`
        );
      }
      if (direction === "response" && REQUEST_DATA_PLACEHOLDER.test(resolved)) {
        throw new ApiValidationError(
          `${context} response header "${name}": resolved value cannot copy request headers or cookies`
        );
      }
      resolvedSet[name] = escapeHostPlaceholders(resolved);
    }
    result.set = resolvedSet;
  }
  if (ops.remove && ops.remove.length > 0) {
    result.remove = [...ops.remove];
  }
  return result.set || result.remove ? result : null;
}

/**
 * Resolves `{{var.*}}` (and `{{secret.*}}` in request headers only), re-checks
 * resolved values for header injection / reflection, and escapes host
 * placeholders (`{env.*}`, `{file.*}`, `{system.*}`).
 */
export function resolveProxyHeaders(
  headers: ProxyHeadersConfig | null | undefined,
  store: ResolvedVariableStore,
  context = "proxy host"
): ProxyHeadersConfig | null {
  if (!headers) return null;
  const request = resolveDirection(headers.request, "request", store, context);
  const response = resolveDirection(headers.response, "response", store, context);
  if (!request && !response) return null;
  const result: ProxyHeadersConfig = {};
  if (request) result.request = request;
  if (response) result.response = response;
  return result;
}

/**
 * Applies `preserveHostHeader` and resolved request header operations onto a
 * Caddy `reverse_proxy` handler. An explicit `Host` in `requestOps.set` or
 * `requestOps.remove` wins over `preserveHostHeader`.
 */
export function applyRequestHeadersToReverseProxy(
  reverseProxyHandler: Record<string, unknown>,
  requestOps: HeaderOperations | null | undefined,
  preserveHostHeader: boolean
): void {
  const hasExplicitSet = Boolean(requestOps?.set && Object.keys(requestOps.set).length > 0);
  const hasExplicitRemove = Boolean(requestOps?.remove && requestOps.remove.length > 0);
  const touchesHost =
    Object.keys(requestOps?.set ?? {}).some((name) => name.toLowerCase() === "host") ||
    (requestOps?.remove ?? []).some((name) => name.toLowerCase() === "host");

  if (!preserveHostHeader && !hasExplicitSet && !hasExplicitRemove) {
    return;
  }

  const existingHeaders = isPlainObject(reverseProxyHandler.headers)
    ? (reverseProxyHandler.headers as Record<string, unknown>)
    : {};
  const existingRequest = isPlainObject(existingHeaders.request)
    ? (existingHeaders.request as Record<string, unknown>)
    : {};
  const existingSet = isPlainObject(existingRequest.set)
    ? { ...(existingRequest.set as Record<string, string[]>) }
    : {};
  const existingDelete = Array.isArray(existingRequest.delete)
    ? [...(existingRequest.delete as string[])]
    : [];

  if (preserveHostHeader && !touchesHost) {
    existingSet.Host = ["{http.request.host}"];
  }

  if (requestOps?.set) {
    for (const [name, value] of Object.entries(requestOps.set)) {
      const folded = name.toLowerCase();
      for (const existingKey of Object.keys(existingSet)) {
        if (existingKey.toLowerCase() === folded && existingKey !== name) {
          delete existingSet[existingKey];
        }
      }
      existingSet[name] = [value];
    }
  }

  const nextDelete = [...existingDelete];
  if (requestOps?.remove) {
    const deleteFolded = new Set(nextDelete.map((name) => name.toLowerCase()));
    for (const name of requestOps.remove) {
      const folded = name.toLowerCase();
      for (const existingKey of Object.keys(existingSet)) {
        if (existingKey.toLowerCase() === folded) {
          delete existingSet[existingKey];
        }
      }
      if (!deleteFolded.has(folded)) {
        deleteFolded.add(folded);
        nextDelete.push(name);
      }
    }
  }

  const nextRequest: Record<string, unknown> = { ...existingRequest };
  if (Object.keys(existingSet).length > 0) nextRequest.set = existingSet;
  else delete nextRequest.set;
  if (nextDelete.length > 0) nextRequest.delete = nextDelete;
  else delete nextRequest.delete;

  reverseProxyHandler.headers = {
    ...existingHeaders,
    request: nextRequest,
  };
}

/**
 * Builds a deferred Caddy `headers` handler for response header operations,
 * or `null` when there are none.
 */
export function buildResponseHeadersHandler(
  responseOps: HeaderOperations | null | undefined
): Record<string, unknown> | null {
  if (!responseOps) return null;
  const setEntries = Object.entries(responseOps.set ?? {});
  const removeList = responseOps.remove ?? [];
  if (setEntries.length === 0 && removeList.length === 0) return null;

  return {
    handler: "headers",
    response: {
      ...(setEntries.length > 0
        ? { set: Object.fromEntries(setEntries.map(([name, value]) => [name, [value]])) }
        : {}),
      ...(removeList.length > 0 ? { delete: [...removeList] } : {}),
      deferred: true,
    },
  };
}
