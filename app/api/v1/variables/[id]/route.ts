import { NextRequest, NextResponse } from "next/server";
import { requireApiPermission, apiErrorResponse } from "@/src/lib/api-auth";
import { ScopeError } from "@/src/lib/access-scope";
import { scopeTagsFor } from "@/src/lib/permissions";
import {
  deleteConfigVariable,
  getConfigVariable,
  getConfigVariableRow,
  isVariableReferencedInCustomJson,
  updateConfigVariable,
} from "@/src/lib/models/config-variables";
import { routeRowId } from "@/src/lib/row-ids";

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    await requireApiPermission(request, "settings:read");
    const { id } = await params;
    const variable = await getConfigVariable(routeRowId(id, "Not found"));
    if (!variable) {
      return NextResponse.json({ error: "Not found" }, { status: 404 });
    }
    return NextResponse.json(variable);
  } catch (error) {
    return apiErrorResponse(error);
  }
}

export async function PUT(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { userId, access } = await requireApiPermission(request, "settings:write");
    const { id } = await params;
    const rowId = routeRowId(id, "Not found");
    const existing = await getConfigVariableRow(rowId);
    if (!existing) {
      return NextResponse.json({ error: "Not found" }, { status: 404 });
    }
    const body = await request.json();
    if ((existing.isSecret || body?.isSecret === true) && !access.isAdmin) {
      throw new ScopeError("Only administrators can manage secrets");
    }
    if (!access.isAdmin && typeof body?.value === "string" && /\{(?:env|file|system)\./i.test(body.value)) {
      throw new ScopeError("Only administrators can use Caddy host placeholders in variables");
    }
    if (
      !access.isAdmin &&
      (await isVariableReferencedInCustomJson(existing.name, existing.isSecret ? "secret" : "var"))
    ) {
      throw new ScopeError("Only administrators can modify variables referenced in custom Caddy JSON");
    }
    const hideHostNames = !access.isAdmin && scopeTagsFor(access, "proxy_hosts") !== null;
    const updated = await updateConfigVariable(rowId, body ?? {}, userId, { hideHostNames });
    return NextResponse.json(updated);
  } catch (error) {
    return apiErrorResponse(error);
  }
}

export async function DELETE(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { userId, access } = await requireApiPermission(request, "settings:write");
    const { id } = await params;
    const rowId = routeRowId(id, "Not found");
    const existing = await getConfigVariableRow(rowId);
    if (!existing) {
      return NextResponse.json({ error: "Not found" }, { status: 404 });
    }
    if (existing.isSecret && !access.isAdmin) {
      throw new ScopeError("Only administrators can manage secrets");
    }
    const hideHostNames = !access.isAdmin && scopeTagsFor(access, "proxy_hosts") !== null;
    await deleteConfigVariable(rowId, userId, { hideHostNames });
    return NextResponse.json({ ok: true });
  } catch (error) {
    return apiErrorResponse(error);
  }
}
