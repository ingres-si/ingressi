/**
 * Allowlisted OWASP CRS rule-exclusion plugins baked into the Caddy image
 * (docker/caddy/crs-plugins/). Pure and free of DB/Node imports so the host
 * editor UI, model validation and Caddy config builder share the same list.
 *
 * Only these official Apache-2.0 plugins can be enabled; arbitrary plugin
 * folders and custom .conf uploads are intentionally not supported.
 */

export const WAF_CRS_PLUGINS_DIR = "/etc/caddy/crs-plugins";

export interface WafCrsPluginMeta {
  readonly id: WafCrsPluginId;
  readonly label: string;
  readonly version: string;
  readonly description: string;
  readonly hasAfter: boolean;
}

export const WAF_CRS_PLUGINS = [
  { id: "nextcloud", label: "Nextcloud", version: "1.8.1", description: "WebDAV, OCS APIs, chunked uploads & sync clients", hasAfter: false },
  { id: "wordpress", label: "WordPress", version: "1.2.0", description: "WP admin, block editor, plugins & REST API", hasAfter: false },
  { id: "drupal", label: "Drupal", version: "1.0.0", description: "Admin UI, node editing & content forms", hasAfter: false },
  { id: "phpmyadmin", label: "phpMyAdmin", version: "1.1.0", description: "SQL query forms, session cookies & admin actions", hasAfter: true },
  { id: "dokuwiki", label: "DokuWiki", version: "1.0.0", description: "Wiki markup editing & media manager", hasAfter: false },
  { id: "phpbb", label: "phpBB", version: "1.0.0", description: "Forum posting, BBCode & moderation", hasAfter: false },
] as const;

export const MAX_CRS_PLUGINS = Math.max(32, WAF_CRS_PLUGINS.length * 2);

export type WafCrsPluginId = (typeof WAF_CRS_PLUGINS)[number]["id"];

export const WAF_CRS_PLUGIN_IDS: readonly WafCrsPluginId[] = WAF_CRS_PLUGINS.map((plugin) => plugin.id);

const PLUGIN_BY_ID: ReadonlyMap<string, WafCrsPluginMeta> = new Map(
  WAF_CRS_PLUGINS.map((plugin) => [plugin.id, plugin])
);

export function isWafCrsPluginId(value: unknown): value is WafCrsPluginId {
  return typeof value === "string" && PLUGIN_BY_ID.has(value);
}

/** Deduplicates, drops unknown values and orders canonically by WAF_CRS_PLUGIN_IDS. */
export function normalizeCrsPlugins(value: unknown): WafCrsPluginId[] {
  if (!Array.isArray(value)) return [];
  const selected = new Set<WafCrsPluginId>();
  for (const item of value) {
    if (isWafCrsPluginId(item)) selected.add(item);
  }
  return WAF_CRS_PLUGIN_IDS.filter((id) => selected.has(id));
}

function formatUnknownPlugin(value: unknown): string {
  if (typeof value === "string") {
    return JSON.stringify(value.slice(0, 64));
  }
  try {
    const serialized = JSON.stringify(value);
    if (serialized !== undefined) return serialized.slice(0, 64);
  } catch {
    // Fall through to typeof summary.
  }
  return typeof value;
}

/** Returns a validation error message when `value` is not a list of bundled plugin IDs, or null. */
export function validateCrsPlugins(value: unknown, field = "waf.crs_plugins"): string | null {
  if (value === undefined || value === null) return null;
  if (!Array.isArray(value)) {
    return `${field} must be an array of bundled CRS plugin IDs (${WAF_CRS_PLUGIN_IDS.join(", ")})`;
  }
  if (value.length > MAX_CRS_PLUGINS) {
    return `${field} must contain at most ${MAX_CRS_PLUGINS} entries`;
  }
  for (const item of value) {
    if (!isWafCrsPluginId(item)) {
      return `${field} contains unknown plugin ${formatUnknownPlugin(item)}. Allowed plugins: ${WAF_CRS_PLUGIN_IDS.join(", ")}`;
    }
  }
  return null;
}

export function crsPluginLabel(id: WafCrsPluginId): string {
  return PLUGIN_BY_ID.get(id)?.label ?? id;
}

/**
 * SecLang Include lines for the given plugins, split into the slots around
 * `@owasp_crs/*.conf`. Paths come strictly from the hardcoded allowlist.
 */
export function crsPluginDirectives(plugins: readonly WafCrsPluginId[]): {
  config: string[];
  before: string[];
  after: string[];
} {
  const config: string[] = [];
  const before: string[] = [];
  const after: string[] = [];
  for (const id of normalizeCrsPlugins(plugins)) {
    const meta = PLUGIN_BY_ID.get(id);
    if (!meta) continue;
    const base = `${WAF_CRS_PLUGINS_DIR}/${meta.id}/${meta.id}-rule-exclusions`;
    config.push(`Include ${base}-config.conf`);
    before.push(`Include ${base}-before.conf`);
    if (meta.hasAfter) after.push(`Include ${base}-after.conf`);
  }
  return { config, before, after };
}
