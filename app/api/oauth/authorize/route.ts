import { NextRequest, NextResponse } from "next/server";
import { auth, checkSameOrigin } from "@/src/lib/auth";
import { mfaEnrolmentRequired } from "@/src/lib/mfa";
import { getUserById } from "@/src/lib/models/user";
import { accessForUser } from "@/ee/custom-roles/access";
import { logAuditEvent } from "@/src/lib/audit";
import {
  authorizationErrorRedirect,
  buildRedirect,
  parseAuthorizationRequest,
} from "@/src/lib/mcp/authorize";
import { getMcpSettings } from "@/src/lib/mcp/config";
import { createAuthorizationCode, saveConsent } from "@/src/lib/mcp/oauth";
import { readBoundedBytes } from "@/src/lib/mcp/oauth-http";
import { scopeString } from "@/src/lib/mcp/scopes";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE_HEADERS = {
  "Cache-Control": "no-store",
  Pragma: "no-cache",
  "X-Content-Type-Options": "nosniff",
};

function consentJson(body: Record<string, unknown>, status: number): NextResponse {
  return NextResponse.json(body, { status, headers: NO_STORE_HEADERS });
}

function consentRedirect(request: NextRequest, url: string): NextResponse {
  // The consent form submits via fetch with Accept: application/json so the
  // dashboard's `form-action 'self'` CSP does not block cross-origin callbacks.
  if ((request.headers.get("accept") ?? "").includes("application/json")) {
    return consentJson({ redirectTo: url }, 200);
  }
  return NextResponse.redirect(url, { status: 303, headers: NO_STORE_HEADERS });
}

/**
 * The consent decision. The form only carries the authorization request
 * again; every value is re-validated here (client, redirect URI, PKCE,
 * scopes, resource), so a tampered hidden field cannot widen the grant.
 */
export async function POST(request: NextRequest) {
  const settings = await getMcpSettings();
  if (!settings.enabled) return new NextResponse("Not found", { status: 404, headers: NO_STORE_HEADERS });

  // A form POST from the consent page: the session cookie decides who
  // approves, and the Origin check stops another site from posting one.
  const csrf = checkSameOrigin(request);
  if (csrf) {
    csrf.headers.set("Cache-Control", "no-store");
    return csrf;
  }

  const session = await auth();
  if (!session?.user?.id) {
    return consentJson({ error: "Unauthorized" }, 401);
  }
  const user = await getUserById(Number(session.user.id));
  if (!user || user.status !== "active") {
    return consentJson({ error: "Unauthorized" }, 401);
  }
  if (await mfaEnrolmentRequired(user.id)) {
    return consentJson({ error: "Set up multi-factor authentication to continue" }, 403);
  }
  const access = await accessForUser({
    id: user.id,
    role: user.role,
    customRoleId: user.customRoleId ?? null,
  });

  let rawBytes: Uint8Array;
  try {
    rawBytes = await readBoundedBytes(request, 32_000);
  } catch {
    return consentJson({ error: "Request body too large" }, 413);
  }

  const contentType = (request.headers.get("content-type") ?? "").toLowerCase();
  let field: (name: string) => string | null;
  if (contentType.startsWith("application/x-www-form-urlencoded")) {
    const formParams = new URLSearchParams(new TextDecoder("utf-8", { fatal: false }).decode(rawBytes));
    const seen = new Set<string>();
    for (const key of formParams.keys()) {
      if (seen.has(key)) {
        return consentJson({ error: "invalid_request", error_description: `Duplicate parameter: ${key.slice(0, 40)}` }, 400);
      }
      seen.add(key);
    }
    field = (name) => {
      const value = formParams.get(name);
      return typeof value === "string" && value !== "" ? value : null;
    };
  } else {
    let form: FormData;
    try {
      const buffer = new ArrayBuffer(rawBytes.byteLength);
      new Uint8Array(buffer).set(rawBytes);
      form = await new Response(buffer, { headers: request.headers }).formData();
    } catch {
      return consentJson({ error: "Invalid form body" }, 400);
    }
    field = (name) => {
      const value = form.get(name);
      return typeof value === "string" && value !== "" ? value : null;
    };
  }

  const params = new URLSearchParams();
  for (const name of [
    "client_id",
    "redirect_uri",
    "response_type",
    "response_mode",
    "state",
    "scope",
    "resource",
    "code_challenge",
    "code_challenge_method",
    "prompt",
  ]) {
    const value = field(name);
    if (value !== null) params.set(name, value);
  }

  const parsed = await parseAuthorizationRequest(params, access);
  if (!parsed.ok) {
    if (parsed.fatal) {
      // Nothing trustworthy to redirect to.
      return consentJson({ error: parsed.error, error_description: parsed.description }, 400);
    }
    return consentRedirect(request, authorizationErrorRedirect(parsed));
  }

  const authorization = parsed.request;
  const decision = field("decision");
  if (decision !== "allow") {
    await logAuditEvent({
      userId: user.id,
      action: "mcp_authorization_denied",
      entityType: "mcp_client",
      summary: `MCP authorization denied for ${authorization.clientName}`,
      data: { clientId: authorization.clientId, scopes: authorization.scopes },
    });
    return consentRedirect(
      request,
      buildRedirect(authorization.redirectUri, {
        state: authorization.state,
        error: "access_denied",
        errorDescription: "The user denied the request",
      })
    );
  }

  await saveConsent(user.id, authorization.clientId, authorization.scopes, authorization.resource);
  const code = await createAuthorizationCode({
    clientId: authorization.clientId,
    userId: user.id,
    redirectUri: authorization.redirectUri,
    codeChallenge: authorization.codeChallenge,
    scopes: authorization.scopes,
    resource: authorization.resource,
  });
  await logAuditEvent({
    userId: user.id,
    action: "mcp_authorization_granted",
    entityType: "mcp_client",
    summary: `MCP client authorized: ${authorization.clientName} (${scopeString(authorization.scopes)})`,
    data: { clientId: authorization.clientId, scopes: authorization.scopes, resource: authorization.resource },
  });

  return consentRedirect(
    request,
    buildRedirect(authorization.redirectUri, { state: authorization.state, code })
  );
}
