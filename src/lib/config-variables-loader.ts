/**
 * Lightweight DB loader for resolved configuration variables and secrets
 * (issue #429). Separated from `models/config-variables.ts` so `caddy.ts` can
 * load variables without creating a circular import with `rejected-apply.ts`.
 */
import { appDb } from "./db";
import { configVariables } from "./db/schema";
import { decryptSecret } from "./secret";
import type { ResolvedVariableStore } from "./config-variables-resolve";

export async function loadResolvedVariableStore(): Promise<ResolvedVariableStore> {
  const rows = await appDb
    .select({
      name: configVariables.name,
      isSecret: configVariables.isSecret,
      value: configVariables.value,
      secretValue: configVariables.secretValue,
    })
    .from(configVariables);

  const vars = new Map<string, string>();
  const secrets = new Map<string, string>();

  for (const row of rows) {
    if (row.isSecret) {
      if (typeof row.secretValue === "string") {
        secrets.set(
          row.name,
          decryptSecret(row.secretValue, `config variable "${row.name}"`)
        );
      }
    } else if (typeof row.value === "string") {
      vars.set(row.name, row.value);
    }
  }

  return { vars, secrets };
}
