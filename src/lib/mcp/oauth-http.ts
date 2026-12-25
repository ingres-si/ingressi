/**
 * HTTP plumbing shared by the OAuth endpoints: reading parameters from a
 * form or a JSON body, client authentication (none, client_secret_basic,
 * client_secret_post), and the RFC 6749 error response.
 */
import { NextResponse } from "next/server";
import { OAuthError, authenticateClientSecret, requireActiveClient, type StoredClient } from "./oauth";
import { logUnexpectedApiError } from "../api-auth";
import { createRateLimiter, type RateLimiter } from "../rate-limit";

const MAX_PARAM_LENGTH = 4_000;
const MAX_OAUTH_BODY_BYTES = 32_000;

/**
 * Shared rate limiters for the public OAuth endpoints (database-backed on
 * PostgreSQL so all web replicas enforce one limit, memory on SQLite).
 * `maxAttempts` is N + 1 because createRateLimiter blocks on attempt N.
 */
export const mcpOAuthRegisterLimiter = createRateLimiter({
  name: "mcp-oauth-register",
  maxAttempts: 21,
  windowMs: 60 * 60 * 1000,
  blockMs: "window",
});

export const mcpOAuthTokenLimiter = createRateLimiter({
  name: "mcp-oauth-token",
  maxAttempts: 121,
  windowMs: 60 * 1000,
  blockMs: "window",
});

export const mcpOAuthRevokeLimiter = createRateLimiter({
  name: "mcp-oauth-revoke",
  maxAttempts: 61,
  windowMs: 60 * 1000,
  blockMs: "window",
});

/** Enforces a fixed-window limit for an OAuth endpoint, throwing 429 when exceeded. */
export async function enforceOAuthRateLimit(
  limiter: RateLimiter,
  key: string,
  description: string
): Promise<void> {
  const outcome = await limiter.registerAttempt(key);
  if (!outcome.blocked) return;
  const retryAfter = Math.max(1, Math.ceil((outcome.retryAfterMs ?? 60_000) / 1000));
  throw new OAuthError("temporarily_unavailable", description, 429, {
    "Retry-After": String(retryAfter),
  });
}

/**
 * Reads a request body up to `maxBytes`, aborting immediately if a chunked or
 * misdeclared body exceeds the limit.
 */
export async function readBoundedBytes(request: Request, maxBytes: number): Promise<Uint8Array> {
  const length = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(length) && length > maxBytes) {
    throw new OAuthError("invalid_request", "Request body too large", 413);
  }
  if (!request.body) {
    const raw = await request.text();
    const bytes = new TextEncoder().encode(raw);
    if (bytes.byteLength > maxBytes) {
      throw new OAuthError("invalid_request", "Request body too large", 413);
    }
    return bytes;
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new OAuthError("invalid_request", "Request body too large", 413);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export async function readBoundedText(request: Request, maxBytes: number): Promise<string> {
  const bytes = await readBoundedBytes(request, maxBytes);
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}

export async function readOAuthParams(request: Request): Promise<Record<string, string>> {
  const contentType = (request.headers.get("content-type") ?? "").toLowerCase();
  const read = (entries: Iterable<[string, unknown]>, rejectDuplicates = false) => {
    const values: Record<string, string> = {};
    for (const [key, value] of entries) {
      if (typeof value !== "string") continue;
      if (key.length > 100 || value.length > MAX_PARAM_LENGTH) {
        throw new OAuthError("invalid_request", `The parameter ${key.slice(0, 40)} is too long`);
      }
      if (rejectDuplicates && Object.prototype.hasOwnProperty.call(values, key)) {
        throw new OAuthError("invalid_request", `Duplicate parameter: ${key.slice(0, 40)}`);
      }
      values[key] = value;
    }
    return values;
  };

  if (contentType.startsWith("application/x-www-form-urlencoded")) {
    let raw: string;
    try {
      raw = await readBoundedText(request, MAX_OAUTH_BODY_BYTES);
    } catch (error) {
      if (error instanceof OAuthError) throw error;
      throw new OAuthError("invalid_request", "Could not read the form body");
    }
    const params = new URLSearchParams(raw);
    return read(params.entries(), true);
  }
  if (contentType.startsWith("application/json")) {
    let raw: string;
    try {
      raw = await readBoundedText(request, MAX_OAUTH_BODY_BYTES);
    } catch (error) {
      if (error instanceof OAuthError) throw error;
      throw new OAuthError("invalid_request", "Could not read the JSON body");
    }
    let body: unknown;
    try {
      body = JSON.parse(raw);
    } catch {
      throw new OAuthError("invalid_request", "Could not read the JSON body");
    }
    if (typeof body !== "object" || body === null || Array.isArray(body)) {
      throw new OAuthError("invalid_request", "The JSON body must be an object");
    }
    return read(Object.entries(body));
  }
  throw new OAuthError(
    "invalid_request",
    "Use application/x-www-form-urlencoded (or application/json)"
  );
}

/** RFC 6749 §2.3.1: Basic credentials are form-urlencoded before base64. */
function decodeBasic(value: string): { clientId: string; secret: string } | null {
  let decoded: string;
  try {
    decoded = Buffer.from(value, "base64").toString("utf8");
  } catch {
    return null;
  }
  const separator = decoded.indexOf(":");
  if (separator < 0) return null;
  try {
    return {
      clientId: decodeURIComponent(decoded.slice(0, separator)),
      secret: decodeURIComponent(decoded.slice(separator + 1)),
    };
  } catch {
    return null;
  }
}

export type AuthenticatedClient = { client: StoredClient; method: "none" | "basic" | "post" };

/**
 * The client the request speaks for. Rejects dual authentication methods
 * (RFC 6749 §2.3) and enforces the client's registered auth method.
 */
export async function authenticateOAuthClient(
  request: Request,
  params: Record<string, string>
): Promise<AuthenticatedClient> {
  const header = request.headers.get("authorization");
  const bodySecret =
    typeof params.client_secret === "string" && params.client_secret !== "" ? params.client_secret : null;
  const bodyClientId =
    typeof params.client_id === "string" && params.client_id !== "" ? params.client_id : null;

  if (header?.startsWith("Basic ")) {
    const basic = decodeBasic(header.slice(6).trim());
    if (!basic) throw new OAuthError("invalid_client", "Malformed Basic credentials", 401);
    if (bodySecret !== null || (bodyClientId !== null && bodyClientId !== basic.clientId)) {
      throw new OAuthError("invalid_request", "Use only one client authentication method", 400);
    }
    const client = await requireActiveClient(basic.clientId);
    if (client.tokenEndpointAuthMethod === "client_secret_post") {
      throw new OAuthError("invalid_client", "This client must authenticate with client_secret_post", 401);
    }
    if (client.tokenEndpointAuthMethod === "none") {
      throw new OAuthError("invalid_client", "Public clients must not send a client secret", 401);
    }
    authenticateClientSecret(client, basic.secret);
    return { client, method: "basic" };
  }

  if (!bodyClientId) throw new OAuthError("invalid_client", "client_id is required", 401);
  const client = await requireActiveClient(bodyClientId);
  if (client.tokenEndpointAuthMethod === "client_secret_basic") {
    throw new OAuthError("invalid_client", "This client must authenticate with HTTP Basic", 401);
  }
  if (client.tokenEndpointAuthMethod === "none" && bodySecret !== null) {
    throw new OAuthError("invalid_client", "Public clients must not send a client secret", 401);
  }
  authenticateClientSecret(client, bodySecret);
  return { client, method: bodySecret === null ? "none" : "post" };
}

export function oauthJson(body: Record<string, unknown>, status = 200, headers: Record<string, string> = {}): NextResponse {
  return NextResponse.json(body, {
    status,
    headers: {
      "Cache-Control": "no-store",
      Pragma: "no-cache",
      "X-Content-Type-Options": "nosniff",
      ...headers,
    },
  });
}

/** An RFC 6749 §5.2 error response; unexpected failures stay opaque. */
export function oauthErrorResponse(error: unknown): NextResponse {
  if (error instanceof OAuthError) {
    return oauthJson(
      { error: error.error, error_description: error.message },
      error.status,
      error.headers
    );
  }
  const errorId = logUnexpectedApiError("Unhandled OAuth endpoint error", error);
  return oauthJson({ error: "server_error", error_description: "Internal server error", errorId }, 500);
}
