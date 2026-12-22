import { NextRequest, NextResponse } from "next/server";
import { requireApiPermission, apiErrorResponse } from "@/src/lib/api-auth";
import { ScopeError } from "@/src/lib/access-scope";
import { createConfigVariable, listConfigVariables } from "@/src/lib/models/config-variables";

export async function GET(request: NextRequest) {
  try {
    await requireApiPermission(request, "settings:read");
    const variables = await listConfigVariables();
    return NextResponse.json(variables);
  } catch (error) {
    return apiErrorResponse(error);
  }
}

export async function POST(request: NextRequest) {
  try {
    const { userId, access } = await requireApiPermission(request, "settings:write");
    const body = await request.json();
    if (body?.isSecret === true && !access.isAdmin) {
      throw new ScopeError("Only administrators can manage secrets");
    }
    if (!access.isAdmin && typeof body?.value === "string" && /\{(?:env|file|system)\./i.test(body.value)) {
      throw new ScopeError("Only administrators can use Caddy host placeholders in variables");
    }
    const created = await createConfigVariable(body ?? {}, userId);
    return NextResponse.json(created, { status: 201 });
  } catch (error) {
    return apiErrorResponse(error);
  }
}
