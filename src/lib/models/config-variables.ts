/**
 * Model and lifecycle management for reusable configuration variables and
 * secrets (`config_variables`, issue #429).
 *
 * Security invariants:
 * - Secrets store AES-256-GCM ciphertext (`enc:v1:...`) in `secretValue` with
 *   `value = null`. Plain variables store plaintext in `value` with
 *   `secretValue = null`.
 * - API/UI views (`toConfigVariableView`) use an explicit allowlist and NEVER
 *   expose `secretValue` or decrypted secret plaintext.
 * - Audit log entries never record secret values.
 * - Changing `isSecret` on an existing entry is forbidden.
 * - Deleting or renaming a variable/secret referenced by any proxy host is
 *   refused with 409 Conflict naming the referencing hosts.
 * - Updating a variable/secret applies the live Caddy config via `applyOrUndo`
 *   so rotating a secret takes effect immediately and rolls back on rejection.
 */
import { eq } from "drizzle-orm";
import { appDb, nowIso } from "../db";
import { configVariables, proxyHosts } from "../db/schema";
import { asc, first, isConstraintViolation } from "../db/ops";
import { ApiClientError, ApiConflictError, ApiValidationError } from "../api-errors";
import { logAuditEvent } from "../audit";
import { encryptSecret } from "../secret";
import { applyOrUndo, caddyAcceptedLastApply } from "../rejected-apply";
import { assertConfigurationEditable } from "../config-replace";
import { parseOptionalJson } from "../caddy-utils";
import { extractHeadersVariableReferences, readStoredProxyHeadersConfig } from "../caddy-headers";
import {
  CONFIG_VARIABLE_NAME_RE,
  ConfigVariableResolutionError,
  MAX_VARIABLE_DESCRIPTION_LENGTH,
  MAX_VARIABLE_VALUE_BYTES,
  extractJsonVariableReferences,
  extractVariableReferences,
  variableRefKey,
  type VariableKind,
  type VariableReference,
} from "../config-variables-resolve";

export type ConfigVariableRow = typeof configVariables.$inferSelect;

export type ConfigVariableView = {
  id: number;
  name: string;
  isSecret: boolean;
  /** Plaintext value for non-secret variables; always `null` for secrets. */
  value: string | null;
  hasValue: boolean;
  description: string | null;
  usageCount: number;
  createdAt: string;
  updatedAt: string;
};

export type CreateConfigVariableInput = {
  name?: unknown;
  isSecret?: unknown;
  value?: unknown;
  description?: unknown;
};

export type UpdateConfigVariableInput = {
  name?: unknown;
  isSecret?: unknown;
  value?: unknown;
  description?: unknown;
};

/** Allowlisted API/UI projection. Never exposes `secretValue` or extra columns. */
export function toConfigVariableView(
  row: ConfigVariableRow,
  usageCount = 0
): ConfigVariableView {
  const isSecret = Boolean(row.isSecret);
  return {
    id: row.id,
    name: row.name,
    isSecret,
    value: isSecret ? null : (row.value ?? ""),
    hasValue: isSecret ? Boolean(row.secretValue) : row.value !== null && row.value !== undefined,
    description: row.description ?? null,
    usageCount,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

function validateVariableName(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new ApiValidationError("Variable name must be a string");
  }
  const name = raw.trim();
  if (!CONFIG_VARIABLE_NAME_RE.test(name)) {
    throw new ApiValidationError(
      "Variable name must start with a letter and contain only letters, digits, '_', '.', or '-' (up to 64 characters)"
    );
  }
  return name;
}

function validateVariableValue(raw: unknown, options: { allowEmpty?: boolean } = {}): string {
  if (typeof raw !== "string") {
    throw new ApiValidationError("Variable value must be a string");
  }
  if (!options.allowEmpty && raw.length === 0) {
    throw new ApiValidationError("Variable value is required");
  }
  if (raw.includes("\u0000")) {
    throw new ApiValidationError("Variable value cannot contain NUL characters");
  }
  if (Buffer.byteLength(raw, "utf8") > MAX_VARIABLE_VALUE_BYTES) {
    throw new ApiValidationError(`Variable value exceeds the ${MAX_VARIABLE_VALUE_BYTES} byte limit`);
  }
  return raw;
}

function validateDescription(raw: unknown): string | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "string") {
    throw new ApiValidationError("Description must be a string");
  }
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed.length > MAX_VARIABLE_DESCRIPTION_LENGTH) {
    throw new ApiValidationError(`Description must be at most ${MAX_VARIABLE_DESCRIPTION_LENGTH} characters`);
  }
  if (trimmed.includes("\u0000")) {
    throw new ApiValidationError("Description cannot contain NUL characters");
  }
  return trimmed;
}

/**
 * Extracts all unique variable/secret references from a proxy host's parsed
 * meta JSON (custom JSON handlers, host headers, and per-path headers).
 */
export function extractHostMetaVariableRefs(meta: {
  custom_pre_handlers_json?: string | null;
  custom_reverse_proxy_json?: string | null;
  headers?: unknown;
  location_rules?: Array<{ headers?: unknown }>;
} | null | undefined): VariableReference[] {
  if (!meta) return [];
  const seen = new Set<string>();
  const refs: VariableReference[] = [];
  const add = (list: readonly VariableReference[]) => {
    for (const ref of list) {
      const key = variableRefKey(ref);
      if (seen.has(key)) continue;
      seen.add(key);
      refs.push(ref);
    }
  };

  for (const jsonText of [meta.custom_pre_handlers_json, meta.custom_reverse_proxy_json]) {
    if (!jsonText) continue;
    const parsed = parseOptionalJson(jsonText);
    if (parsed !== null) {
      add(extractJsonVariableReferences(parsed));
    } else {
      add(extractVariableReferences(jsonText));
    }
  }

  add(extractHeadersVariableReferences(readStoredProxyHeadersConfig(meta.headers)));
  for (const rule of meta.location_rules ?? []) {
    add(extractHeadersVariableReferences(readStoredProxyHeadersConfig(rule?.headers)));
  }

  return refs;
}

/** Counts how many proxy hosts reference each `kind.name` key. */
export async function countVariableUsages(): Promise<Map<string, number>> {
  const rows = await appDb.select({ meta: proxyHosts.meta }).from(proxyHosts);
  const counts = new Map<string, number>();
  for (const row of rows) {
    if (!row.meta) continue;
    const parsed = parseOptionalJson(row.meta);
    if (!parsed || typeof parsed !== "object") continue;
    for (const ref of extractHostMetaVariableRefs(parsed as Parameters<typeof extractHostMetaVariableRefs>[0])) {
      const key = variableRefKey(ref);
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
  }
  return counts;
}

/** Returns proxy host names referencing the given variable/secret. */
export async function findProxyHostsReferencingVariable(
  name: string,
  kind: VariableKind
): Promise<Array<{ id: number; name: string }>> {
  const rows = await appDb
    .select({ id: proxyHosts.id, name: proxyHosts.name, meta: proxyHosts.meta })
    .from(proxyHosts)
    .orderBy(asc(proxyHosts.id));
  const targetKey = `${kind}.${name}`;
  const matches: Array<{ id: number; name: string }> = [];
  for (const row of rows) {
    if (!row.meta) continue;
    const parsed = parseOptionalJson(row.meta);
    if (!parsed || typeof parsed !== "object") continue;
    const refs = extractHostMetaVariableRefs(parsed as Parameters<typeof extractHostMetaVariableRefs>[0]);
    if (refs.some((ref) => variableRefKey(ref) === targetKey)) {
      matches.push({ id: row.id, name: row.name });
    }
  }
  return matches;
}

/**
 * True when any proxy host references this variable/secret inside its
 * admin-only raw Caddy JSON (`custom_pre_handlers_json` or
 * `custom_reverse_proxy_json`). Non-administrators must not modify such
 * entries because doing so would let them alter admin-controlled Caddy JSON.
 */
export async function isVariableReferencedInCustomJson(
  name: string,
  kind: VariableKind
): Promise<boolean> {
  const rows = await appDb.select({ meta: proxyHosts.meta }).from(proxyHosts);
  const targetKey = `${kind}.${name}`;
  for (const row of rows) {
    if (!row.meta) continue;
    const parsed = parseOptionalJson(row.meta);
    if (!parsed || typeof parsed !== "object") continue;
    const meta = parsed as {
      custom_pre_handlers_json?: string | null;
      custom_reverse_proxy_json?: string | null;
    };
    for (const jsonText of [meta.custom_pre_handlers_json, meta.custom_reverse_proxy_json]) {
      if (!jsonText) continue;
      const parsedJson = parseOptionalJson(jsonText);
      const refs =
        parsedJson !== null
          ? extractJsonVariableReferences(parsedJson)
          : extractVariableReferences(jsonText);
      if (refs.some((ref) => variableRefKey(ref) === targetKey)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Validates that every variable/secret placeholder referenced by a proxy host
 * exists and matches its declared kind (`var` vs `secret`).
 */
export async function assertProxyHostVariableRefsValid(refs: readonly VariableReference[]): Promise<void> {
  if (refs.length === 0) return;
  const rows = await appDb
    .select({ name: configVariables.name, isSecret: configVariables.isSecret })
    .from(configVariables);
  const byName = new Map(rows.map((row) => [row.name, row.isSecret]));

  for (const ref of refs) {
    if (!byName.has(ref.name)) {
      throw new ApiValidationError(
        `Unknown ${ref.kind === "secret" ? "secret" : "variable"} {{${ref.kind}.${ref.name}}}. Create it under Settings → Variables and secrets first.`
      );
    }
    const storedIsSecret = Boolean(byName.get(ref.name));
    if (ref.kind === "secret" && !storedIsSecret) {
      throw new ApiValidationError(
        `{{secret.${ref.name}}} refers to a plain variable; use {{var.${ref.name}}} instead.`
      );
    }
    if (ref.kind === "var" && storedIsSecret) {
      throw new ApiValidationError(
        `{{var.${ref.name}}} refers to a secret; use {{secret.${ref.name}}} instead.`
      );
    }
  }
}

async function assertNameAvailable(name: string, excludeId?: number): Promise<void> {
  const rows = await appDb
    .select({ id: configVariables.id, name: configVariables.name })
    .from(configVariables);
  const folded = name.toLowerCase();
  const conflict = rows.find((row) => row.id !== excludeId && row.name.toLowerCase() === folded);
  if (conflict) {
    throw new ApiConflictError(
      `A variable or secret named "${conflict.name}" already exists (names are matched case-insensitively)`
    );
  }
}

export async function listConfigVariableRows(): Promise<ConfigVariableRow[]> {
  return await appDb.select().from(configVariables).orderBy(asc(configVariables.name));
}

export async function listConfigVariables(): Promise<ConfigVariableView[]> {
  const [rows, counts] = await Promise.all([listConfigVariableRows(), countVariableUsages()]);
  return rows.map((row) =>
    toConfigVariableView(row, counts.get(`${row.isSecret ? "secret" : "var"}.${row.name}`) ?? 0)
  );
}

export async function getConfigVariableRow(id: number): Promise<ConfigVariableRow | null> {
  return (await first(appDb.select().from(configVariables).where(eq(configVariables.id, id)).limit(1))) ?? null;
}

export async function getConfigVariable(id: number): Promise<ConfigVariableView | null> {
  const row = await getConfigVariableRow(id);
  if (!row) return null;
  const counts = await countVariableUsages();
  return toConfigVariableView(row, counts.get(`${row.isSecret ? "secret" : "var"}.${row.name}`) ?? 0);
}

export async function createConfigVariable(
  input: CreateConfigVariableInput,
  userId: number
): Promise<ConfigVariableView> {
  await assertConfigurationEditable();
  const name = validateVariableName(input.name);
  const isSecret = Boolean(input.isSecret);
  if (input.isSecret !== undefined && typeof input.isSecret !== "boolean") {
    throw new ApiValidationError("isSecret must be a boolean");
  }
  const value = validateVariableValue(input.value, { allowEmpty: !isSecret });
  const description = validateDescription(input.description);

  await assertNameAvailable(name);

  const now = nowIso();
  let created: ConfigVariableRow;
  try {
    const [row] = await appDb
      .insert(configVariables)
      .values({
        name,
        isSecret,
        value: isSecret ? null : value,
        secretValue: isSecret ? encryptSecret(value) : null,
        description,
        createdBy: userId,
        createdAt: now,
        updatedAt: now,
      })
      .returning();
    created = row;
  } catch (error) {
    if (isConstraintViolation(error)) {
      throw new ApiConflictError(`A variable or secret named "${name}" already exists`);
    }
    throw error;
  }

  await logAuditEvent({
    userId,
    action: "config_variable_created",
    entityType: "config_variable",
    entityId: created.id,
    summary: `Created ${isSecret ? "secret" : "variable"} "${name}"`,
    data: { name, isSecret, description },
  });

  return toConfigVariableView(created, 0);
}

function formatReferencingHosts(
  hosts: readonly { id: number; name: string }[],
  hideHostNames = false
): string {
  if (hideHostNames) {
    return `${hosts.length} proxy ${hosts.length === 1 ? "host" : "hosts"}`;
  }
  const shown = hosts.slice(0, 5).map((host) => `"${host.name}"`).join(", ");
  return hosts.length > 5 ? `${shown} and ${hosts.length - 5} more` : shown;
}

export async function updateConfigVariable(
  id: number,
  input: UpdateConfigVariableInput,
  userId: number,
  options: { hideHostNames?: boolean } = {}
): Promise<ConfigVariableView> {
  await assertConfigurationEditable();
  const existing = await getConfigVariableRow(id);
  if (!existing) {
    throw new ApiClientError("Variable or secret not found", 404);
  }

  if (input.isSecret !== undefined && input.isSecret !== existing.isSecret) {
    throw new ApiValidationError("Cannot change whether an existing entry is a secret or a plain variable");
  }

  const nextName = input.name !== undefined ? validateVariableName(input.name) : existing.name;
  const kind: VariableKind = existing.isSecret ? "secret" : "var";
  const refs = await findProxyHostsReferencingVariable(existing.name, kind);

  if (nextName !== existing.name) {
    if (refs.length > 0) {
      throw new ApiConflictError(
        `Cannot rename "${existing.name}" while it is referenced by ${formatReferencingHosts(refs, options.hideHostNames)}`
      );
    }
    await assertNameAvailable(nextName, existing.id);
  }

  const nextDescription =
    input.description !== undefined ? validateDescription(input.description) : existing.description;

  let nextValue = existing.value;
  let nextSecretValue = existing.secretValue;
  let valueChanged = false;

  if (input.value !== undefined) {
    if (existing.isSecret) {
      // Blank string or null on a secret update keeps the existing secret intact.
      if (typeof input.value === "string" && input.value.length > 0) {
        const validated = validateVariableValue(input.value, { allowEmpty: false });
        nextSecretValue = encryptSecret(validated);
        nextValue = null;
        valueChanged = true;
      } else if (input.value !== "" && input.value !== null) {
        throw new ApiValidationError("Secret value must be a string");
      }
    } else {
      const validated = validateVariableValue(input.value, { allowEmpty: true });
      valueChanged = validated !== (existing.value ?? "");
      nextValue = validated;
      nextSecretValue = null;
    }
  }

  const acceptedBefore = valueChanged && refs.length > 0 ? await caddyAcceptedLastApply() : false;
  const updatedAt = nowIso();
  let updated: ConfigVariableRow;
  try {
    const [row] = await appDb
      .update(configVariables)
      .set({
        name: nextName,
        value: nextValue,
        secretValue: nextSecretValue,
        description: nextDescription,
        updatedAt,
      })
      .where(eq(configVariables.id, id))
      .returning();
    updated = row;
  } catch (error) {
    if (isConstraintViolation(error)) {
      throw new ApiConflictError(`A variable or secret named "${nextName}" already exists`);
    }
    throw error;
  }

  // Push updated values to live Caddy immediately when referenced by any host.
  if (valueChanged && refs.length > 0) {
    const undo = async () => {
      await appDb
        .update(configVariables)
        .set({
          name: existing.name,
          value: existing.value,
          secretValue: existing.secretValue,
          description: existing.description,
          updatedAt: existing.updatedAt,
        })
        .where(eq(configVariables.id, id));
    };
    try {
      await applyOrUndo({
        actorUserId: userId,
        acceptedBefore,
        what: existing.isSecret ? "secret" : "variable",
        undo,
      });
    } catch (error) {
      // Errors thrown while building the config (e.g. control chars or request
      // header reflection after variable substitution) happen before Caddy is
      // called; restore the prior DB row so the invalid value is never kept.
      if (error instanceof ApiValidationError || error instanceof ConfigVariableResolutionError) {
        await undo();
      }
      throw error;
    }
  }

  await logAuditEvent({
    userId,
    action: "config_variable_updated",
    entityType: "config_variable",
    entityId: updated.id,
    summary: `Updated ${existing.isSecret ? "secret" : "variable"} "${updated.name}"`,
    data: {
      name: updated.name,
      previousName: nextName !== existing.name ? existing.name : undefined,
      isSecret: existing.isSecret,
      valueChanged,
      description: updated.description,
    },
  });

  return toConfigVariableView(updated, refs.length);
}

export async function deleteConfigVariable(
  id: number,
  userId: number,
  options: { hideHostNames?: boolean } = {}
): Promise<void> {
  await assertConfigurationEditable();
  const existing = await getConfigVariableRow(id);
  if (!existing) {
    throw new ApiClientError("Variable or secret not found", 404);
  }

  const kind: VariableKind = existing.isSecret ? "secret" : "var";
  const refs = await findProxyHostsReferencingVariable(existing.name, kind);
  if (refs.length > 0) {
    throw new ApiConflictError(
      `Cannot delete ${existing.isSecret ? "secret" : "variable"} "${existing.name}" because it is referenced by ${formatReferencingHosts(refs, options.hideHostNames)}`
    );
  }

  await appDb.delete(configVariables).where(eq(configVariables.id, id));

  await logAuditEvent({
    userId,
    action: "config_variable_deleted",
    entityType: "config_variable",
    entityId: existing.id,
    summary: `Deleted ${existing.isSecret ? "secret" : "variable"} "${existing.name}"`,
    data: { name: existing.name, isSecret: existing.isSecret },
  });
}
