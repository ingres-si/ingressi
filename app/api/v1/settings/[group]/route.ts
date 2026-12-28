import { NextRequest, NextResponse } from "next/server";
import { requireApiPermission, apiErrorResponse, logUnexpectedApiError } from "@/src/lib/api-auth";
import { ApiClientError } from "@/src/lib/api-errors";
import { getInstanceMode, setInstanceMode, getSlaveMasterToken, setSlaveMasterToken } from "@/src/lib/instance-sync";
import { instanceSyncTokenValidationError } from "@/src/lib/instance-sync-token";
import { assertSettingsPayloadSize, SettingsValidationError } from "@/src/lib/settings-validation";
import { withSettingsUpdateLock } from "@/src/lib/settings-update-lock";
import { assertSettingsWriteAllowed } from "@/src/lib/access-scope";
import type { Access } from "@/src/lib/permissions";
import {
  isSensitiveSettingsGroup,
  readSettingsGroup,
  SETTINGS_HANDLERS,
  SettingsApplyError,
  updateSettingsGroup,
} from "@/src/lib/settings-groups";

/**
 * Groups that belong to other permission areas than "settings": the instance
 * mode and the slave's sync token are instance-sync configuration, and the
 * global WAF settings belong to the WAF.
 */
const INSTANCE_GROUPS = new Set(["instance-mode", "sync-token"]);
const WAF_GROUPS = new Set(["waf"]);

function unknownKey(input: Record<string, unknown>, allowed: readonly string[]): string | null {
  const allowedKeys = new Set(allowed);
  return Object.keys(input).find((key) => !allowedKeys.has(key)) ?? null;
}

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ group: string }> }
) {
  try {
    const { group } = await params;
    if (INSTANCE_GROUPS.has(group)) {
      await requireApiPermission(request, "instances:read");
    } else if (WAF_GROUPS.has(group)) {
      await requireApiPermission(request, "waf:read");
    } else {
      await requireApiPermission(request, "settings:read");
    }

    if (group === "instance-mode") {
      const mode = await getInstanceMode();
      return NextResponse.json({ mode });
    }

    if (group === "sync-token") {
      const token = await getSlaveMasterToken();
      return NextResponse.json({ has_token: token !== null });
    }

    if (!SETTINGS_HANDLERS[group]) {
      return NextResponse.json({ error: "Unknown settings group" }, { status: 404 });
    }

    const value = await readSettingsGroup(group);
    if (isSensitiveSettingsGroup(group)) {
      return NextResponse.json(value, { headers: { "Cache-Control": "no-store" } });
    }
    return NextResponse.json(value);
  } catch (error) {
    return apiErrorResponse(error);
  }
}

export async function PUT(
  request: NextRequest,
  { params }: { params: Promise<{ group: string }> }
) {
  try {
    const { group } = await params;
    let actorUserId: number | null = null;
    let settingsAccess: Access | null = null;
    if (INSTANCE_GROUPS.has(group)) {
      await requireApiPermission(request, "instances:write");
    } else if (WAF_GROUPS.has(group)) {
      actorUserId = (await requireApiPermission(request, "waf:write")).userId;
    } else {
      const caller = await requireApiPermission(request, "settings:write");
      actorUserId = caller.userId;
      settingsAccess = caller.access;
    }
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return NextResponse.json({ error: "Invalid JSON payload" }, { status: 400 });
    }

    if (typeof body !== "object" || body === null || Array.isArray(body)) {
      return NextResponse.json({ error: "Settings payload must be an object" }, { status: 400 });
    }
    const input = body as Record<string, unknown>;

    if (INSTANCE_GROUPS.has(group)) {
      if (settingsAccess) assertSettingsWriteAllowed(settingsAccess, group, input);
      try {
        assertSettingsPayloadSize(input);
      } catch (error) {
        if (error instanceof SettingsValidationError) {
          return NextResponse.json({ error: error.message }, { status: 400 });
        }
        throw error;
      }
    }

    if (group === "instance-mode") {
      const unexpected = unknownKey(input, ["mode"]);
      if (unexpected) {
        return NextResponse.json(
          { error: `instance-mode settings contains unknown field: ${unexpected}` },
          { status: 400 }
        );
      }
      const validModes = ["standalone", "master", "slave"];
      if (!validModes.includes(input.mode as string)) {
        return NextResponse.json(
          { error: `Invalid mode. Must be one of: ${validModes.join(", ")}` },
          { status: 400 }
        );
      }
      return await withSettingsUpdateLock(async () => {
        await setInstanceMode(input.mode as "standalone" | "master" | "slave");
        return NextResponse.json({ ok: true });
      });
    }

    if (group === "sync-token") {
      const unexpected = unknownKey(input, ["token"]);
      if (unexpected) {
        return NextResponse.json(
          { error: `sync-token settings contains unknown field: ${unexpected}` },
          { status: 400 }
        );
      }
      const token = input.token ?? null;
      const validationError = token === null ? null : instanceSyncTokenValidationError(token);
      if (validationError) {
        return NextResponse.json(
          { error: `${validationError}; token must otherwise be null` },
          { status: 400 }
        );
      }
      // instanceSyncTokenValidationError rejects every non-string value above.
      return await withSettingsUpdateLock(async () => {
        await setSlaveMasterToken(token as string | null);
        return NextResponse.json({ ok: true });
      });
    }

    await updateSettingsGroup(group, input, {
      actorUserId,
      access: settingsAccess,
      onApplyError: logUnexpectedApiError,
    });
    return NextResponse.json({ ok: true });
  } catch (error) {
    if (error instanceof SettingsApplyError) {
      return NextResponse.json({ error: error.message }, { status: error.status });
    }
    if (error instanceof ApiClientError) {
      return NextResponse.json({ error: error.message }, { status: error.status });
    }
    return apiErrorResponse(error);
  }
}
