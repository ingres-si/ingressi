import { NextRequest, NextResponse } from "next/server";
import { getClientIp } from "@/src/lib/client-ip";
import { getMcpSettings } from "@/src/lib/mcp/config";
import { OAuthError, registerClient } from "@/src/lib/mcp/oauth";
import {
  enforceOAuthRateLimit,
  mcpOAuthRegisterLimiter,
  oauthErrorResponse,
  readBoundedText,
} from "@/src/lib/mcp/oauth-http";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * RFC 7591 dynamic client registration. Open when MCP is enabled and dynamic
 * registration is not switched off; rate-limited per address because it is
 * the one unauthenticated write on the instance.
 */
export async function POST(request: NextRequest) {
  try {
    const settings = await getMcpSettings();
    if (!settings.enabled) {
      throw new OAuthError("registration_not_supported", "The MCP server is disabled", 403);
    }
    if (!settings.allowDynamicRegistration) {
      throw new OAuthError(
        "registration_not_supported",
        "This instance does not allow MCP clients to register themselves; ask an administrator",
        403
      );
    }

    const ip = getClientIp(request.headers);
    await enforceOAuthRateLimit(
      mcpOAuthRegisterLimiter,
      ip,
      "Too many client registrations from this address"
    );

    const contentType = (request.headers.get("content-type") ?? "").toLowerCase();
    if (!contentType.startsWith("application/json")) {
      throw new OAuthError("invalid_client_metadata", "Use application/json");
    }
    let raw: string;
    try {
      raw = await readBoundedText(request, 16_000);
    } catch (error) {
      if (error instanceof OAuthError && error.status === 413) {
        throw new OAuthError("invalid_client_metadata", "The client metadata is too large", 413);
      }
      throw new OAuthError("invalid_client_metadata", "The JSON body is not valid");
    }
    let body: unknown;
    try {
      body = JSON.parse(raw);
    } catch {
      throw new OAuthError("invalid_client_metadata", "The JSON body is not valid");
    }
    if (typeof body !== "object" || body === null || Array.isArray(body)) {
      throw new OAuthError("invalid_client_metadata", "The JSON body must be an object");
    }

    const client = await registerClient(body as Record<string, unknown>);
    const issuedAt = Math.floor(Date.parse(client.createdAt) / 1000) || Math.floor(Date.now() / 1000);
    return NextResponse.json(
      {
        client_id: client.clientId,
        ...(client.clientSecret ? { client_secret: client.clientSecret } : {}),
        client_id_issued_at: issuedAt,
        ...(client.clientSecret ? { client_secret_expires_at: 0 } : {}),
        client_name: client.name,
        redirect_uris: client.redirectUris,
        grant_types: client.grantTypes,
        response_types: ["code"],
        token_endpoint_auth_method: client.tokenEndpointAuthMethod,
      },
      {
        status: 201,
        headers: {
          "Cache-Control": "no-store",
          Pragma: "no-cache",
          "X-Content-Type-Options": "nosniff",
        },
      }
    );
  } catch (error) {
    return oauthErrorResponse(error);
  }
}
