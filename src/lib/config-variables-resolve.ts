/**
 * Pure placeholder parsing and single-pass substitution for configuration
 * variables and secrets (issue #429). No DB, crypto, or filesystem access.
 *
 * Syntax: `{{var.NAME}}` and `{{secret.NAME}}`. Double braces never collide
 * with Caddy's own single-brace placeholders (`{http.*}`, `{env.*}`).
 *
 * Security invariants:
 * - Substitution is strictly single-pass: replacement values are never scanned
 *   for placeholders again, so a plain variable holding `{{secret.X}}` cannot
 *   exfiltrate a secret.
 * - JSON values are parsed first and resolved only at string leaves (see
 *   resolveJsonVariables), never via raw text replacement, so values with
 *   quotes, backslashes, or newlines cannot break or inject JSON structure.
 * - Errors name only the placeholder kind and key, never any secret value.
 */

export const CONFIG_VARIABLE_NAME_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
export const VARIABLE_PLACEHOLDER_SOURCE = "\\{\\{(var|secret)\\.([A-Za-z][A-Za-z0-9_.-]{0,63})\\}\\}";
export const MAX_VARIABLE_VALUE_BYTES = 16_384;
export const MAX_VARIABLE_DESCRIPTION_LENGTH = 500;

export type VariableKind = "var" | "secret";

export type VariableReference = {
  kind: VariableKind;
  name: string;
};

export type ResolvedVariableStore = {
  vars: ReadonlyMap<string, string>;
  secrets: ReadonlyMap<string, string>;
};

export function emptyVariableStore(): ResolvedVariableStore {
  return {
    vars: new Map(),
    secrets: new Map(),
  };
}

export class ConfigVariableResolutionError extends Error {
  readonly kind: VariableKind;
  readonly variableName: string;

  constructor(message: string, kind: VariableKind, variableName: string) {
    super(message);
    this.name = "ConfigVariableResolutionError";
    this.kind = kind;
    this.variableName = variableName;
  }
}

export function variableRefKey(ref: VariableReference): string {
  return `${ref.kind}.${ref.name}`;
}

export function formatVariablePlaceholder(kind: VariableKind, name: string): string {
  return `{{${kind}.${name}}}`;
}

/** Extracts unique `{{var.NAME}}` and `{{secret.NAME}}` references from text. */
export function extractVariableReferences(text: string | null | undefined): VariableReference[] {
  if (!text) return [];
  const regex = new RegExp(VARIABLE_PLACEHOLDER_SOURCE, "g");
  const seen = new Set<string>();
  const refs: VariableReference[] = [];
  for (const match of text.matchAll(regex)) {
    const kind = match[1] as VariableKind;
    const name = match[2];
    const key = `${kind}.${name}`;
    if (seen.has(key)) continue;
    seen.add(key);
    refs.push({ kind, name });
  }
  return refs;
}

/** Extracts unique variable references from all string leaves of a parsed JSON value. */
export function extractJsonVariableReferences(value: unknown): VariableReference[] {
  const seen = new Set<string>();
  const refs: VariableReference[] = [];
  const walk = (node: unknown) => {
    if (typeof node === "string") {
      for (const ref of extractVariableReferences(node)) {
        const key = variableRefKey(ref);
        if (seen.has(key)) continue;
        seen.add(key);
        refs.push(ref);
      }
      return;
    }
    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }
    if (node && typeof node === "object") {
      for (const item of Object.values(node as Record<string, unknown>)) walk(item);
    }
  };
  walk(value);
  return refs;
}

/** True when `text` contains any `{{secret.NAME}}` placeholder. */
export function hasSecretReferences(text: string | null | undefined): boolean {
  if (!text) return false;
  const regex = new RegExp(VARIABLE_PLACEHOLDER_SOURCE, "g");
  for (const match of text.matchAll(regex)) {
    if (match[1] === "secret") return true;
  }
  return false;
}

/** Resolves placeholders in a single string using a single non-recursive pass. */
export function resolveStringVariables(
  value: string,
  store: ResolvedVariableStore,
  options: { allowSecrets: boolean; context?: string }
): string {
  if (!value.includes("{{")) return value;
  const regex = new RegExp(VARIABLE_PLACEHOLDER_SOURCE, "g");
  const where = options.context ? ` in ${options.context}` : "";
  return value.replace(regex, (_full, rawKind: string, name: string) => {
    const kind = rawKind as VariableKind;
    if (kind === "secret") {
      if (!options.allowSecrets) {
        throw new ConfigVariableResolutionError(
          `Secret placeholder {{secret.${name}}} is not allowed${where}`,
          kind,
          name
        );
      }
      if (!store.secrets.has(name)) {
        const hint = store.vars.has(name)
          ? ` ("${name}" is a variable, use {{var.${name}}})`
          : "";
        throw new ConfigVariableResolutionError(
          `Unknown secret {{secret.${name}}}${where}${hint}`,
          kind,
          name
        );
      }
      return store.secrets.get(name)!;
    }
    if (!store.vars.has(name)) {
      const hint = store.secrets.has(name)
        ? ` ("${name}" is a secret, use {{secret.${name}}})`
        : "";
      throw new ConfigVariableResolutionError(
        `Unknown variable {{var.${name}}}${where}${hint}`,
        kind,
        name
      );
    }
    return store.vars.get(name)!;
  });
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

/**
 * Resolves placeholders across all string leaves of a parsed JSON value.
 * Object keys are preserved as-is so only values can carry placeholders.
 */
export function resolveJsonVariables(
  value: unknown,
  store: ResolvedVariableStore,
  options: { allowSecrets: boolean; context?: string }
): unknown {
  if (typeof value === "string") {
    return resolveStringVariables(value, store, options);
  }
  if (Array.isArray(value)) {
    return value.map((item) => resolveJsonVariables(item, store, options));
  }
  if (isPlainObject(value)) {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [key, resolveJsonVariables(item, store, options)])
    );
  }
  return value;
}

/** True if two lists of variable references contain the exact same set of keys. */
export function sameVariableRefs(a: readonly VariableReference[], b: readonly VariableReference[]): boolean {
  const keysA = new Set(a.map(variableRefKey));
  const keysB = new Set(b.map(variableRefKey));
  if (keysA.size !== keysB.size) return false;
  for (const key of keysA) {
    if (!keysB.has(key)) return false;
  }
  return true;
}

/**
 * Returns a deterministic list of secret references (`secret.NAME`) appearing
 * in a string, sorted and deduplicated. Used for permission checks.
 */
export function secretRefSignature(texts: readonly (string | null | undefined)[]): string[] {
  const seen = new Set<string>();
  for (const text of texts) {
    for (const ref of extractVariableReferences(text)) {
      if (ref.kind === "secret") seen.add(ref.name);
    }
  }
  return [...seen].sort();
}
