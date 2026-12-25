import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { builtInAccess, type Access } from "@/src/lib/permissions";
import { ApiConflictError } from "@/src/lib/api-errors";

vi.mock("@/src/lib/api-auth", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/src/lib/api-auth")>()),
  requireApiPermission: vi.fn(),
}));

vi.mock("@/src/lib/models/config-variables", () => ({
  listConfigVariables: vi.fn(),
  createConfigVariable: vi.fn(),
  getConfigVariable: vi.fn(),
  getConfigVariableRow: vi.fn(),
  isVariableReferencedInCustomJson: vi.fn(),
  updateConfigVariable: vi.fn(),
  deleteConfigVariable: vi.fn(),
}));

import { requireApiPermission } from "@/src/lib/api-auth";
import {
  createConfigVariable,
  deleteConfigVariable,
  getConfigVariableRow,
  isVariableReferencedInCustomJson,
  updateConfigVariable,
} from "@/src/lib/models/config-variables";
import { POST } from "@/app/api/v1/variables/route";
import { DELETE, PUT } from "@/app/api/v1/variables/[id]/route";

function nonAdmin(scopeTags: string[] = []): Access {
  return {
    ...builtInAccess(2, "viewer"),
    permissions: new Set(["settings:read", "settings:write"]),
    scopeTags,
  };
}

describe("variables API security guards", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getConfigVariableRow).mockResolvedValue({
      id: 1,
      name: "PLAIN_VAR",
      isSecret: false,
      value: "v1",
      secretValue: null,
      description: null,
      createdBy: 1,
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
    });
    vi.mocked(isVariableReferencedInCustomJson).mockResolvedValue(false);
  });

  it("blocks non-admins from putting Caddy host placeholders in variables on create or update", async () => {
    vi.mocked(requireApiPermission).mockResolvedValue({
      userId: 2,
      role: "viewer",
      authMethod: "session",
      access: nonAdmin(),
    });

    for (const placeholder of ["{env.SESSION_SECRET}", "{file./etc/passwd}", "{system.hostname}"]) {
      const createRes = await POST(
        new NextRequest("http://localhost/api/v1/variables", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ name: "LEAK", isSecret: false, value: placeholder }),
        })
      );
      expect(createRes.status).toBe(403);
      expect(createConfigVariable).not.toHaveBeenCalled();

      const updateRes = await PUT(
        new NextRequest("http://localhost/api/v1/variables/1", {
          method: "PUT",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ value: placeholder }),
        }),
        { params: Promise.resolve({ id: "1" }) }
      );
      expect(updateRes.status).toBe(403);
      expect(updateConfigVariable).not.toHaveBeenCalled();
    }
  });

  it("blocks non-admins from modifying a plain variable referenced in custom Caddy JSON", async () => {
    vi.mocked(requireApiPermission).mockResolvedValue({
      userId: 2,
      role: "viewer",
      authMethod: "session",
      access: nonAdmin(),
    });
    vi.mocked(isVariableReferencedInCustomJson).mockResolvedValue(true);

    const res = await PUT(
      new NextRequest("http://localhost/api/v1/variables/1", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ value: "tampered" }),
      }),
      { params: Promise.resolve({ id: "1" }) }
    );
    expect(res.status).toBe(403);
    expect(await res.json()).toMatchObject({ error: expect.stringMatching(/custom Caddy JSON/i) });
    expect(updateConfigVariable).not.toHaveBeenCalled();
  });

  it("passes hideHostNames=true for tag-scoped roles on PUT and DELETE", async () => {
    vi.mocked(requireApiPermission).mockResolvedValue({
      userId: 2,
      role: "viewer",
      authMethod: "session",
      access: nonAdmin(["team-a"]),
    });
    vi.mocked(updateConfigVariable).mockRejectedValueOnce(
      new ApiConflictError('Cannot rename "PLAIN_VAR" while it is referenced by 2 proxy hosts')
    );
    vi.mocked(deleteConfigVariable).mockRejectedValueOnce(
      new ApiConflictError('Cannot delete variable "PLAIN_VAR" because it is referenced by 2 proxy hosts')
    );

    const putRes = await PUT(
      new NextRequest("http://localhost/api/v1/variables/1", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ name: "NEW_NAME" }),
      }),
      { params: Promise.resolve({ id: "1" }) }
    );
    expect(putRes.status).toBe(409);
    expect(updateConfigVariable).toHaveBeenCalledWith(1, { name: "NEW_NAME" }, 2, { hideHostNames: true });

    const delRes = await DELETE(
      new NextRequest("http://localhost/api/v1/variables/1", { method: "DELETE" }),
      { params: Promise.resolve({ id: "1" }) }
    );
    expect(delRes.status).toBe(409);
    expect(deleteConfigVariable).toHaveBeenCalledWith(1, 2, { hideHostNames: true });
  });
});
