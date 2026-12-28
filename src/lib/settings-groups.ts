/**
 * Shared read/write handlers for global settings groups, used by both
 * /api/v1/settings/[group] and the MCP server so validation, credential
 * redaction, locking, Caddy apply, rollback and audit logging live in one place.
 */
import {
  getGeneralSettings, saveGeneralSettings,
  getAcmeSettings, saveAcmeSettings,
  getCloudflareSettings, saveCloudflareSettings,
  getAuthentikSettings, saveAuthentikSettings,
  getForwardAuthSettings, saveForwardAuthSettings,
  getMetricsSettings, saveMetricsSettings,
  getLoggingSettings, saveLoggingSettings,
  getDnsSettings, saveDnsSettings,
  getDnsProviderSettings, saveDnsProviderSettings,
  getUpstreamDnsResolutionSettings, saveUpstreamDnsResolutionSettings,
  getGeoBlockSettings, saveGeoBlockSettings,
  getWafSettings, saveWafSettings,
  getErrorPagesSettings, saveErrorPagesSettings,
  getDefaultResponseSettings, saveDefaultResponseSettings,
  getResponseHeadersSettings, saveResponseHeadersSettings,
  getTrustedProxiesSettings, saveTrustedProxiesSettings,
  getRateLimitSettings, saveRateLimitSettings,
  getSetting, setSetting, clearSetting,
  type CloudflareSettings,
  type DnsProviderSettings,
} from "./settings";
import { applyCaddyConfig } from "./caddy";
import { caddyRejectionDetail } from "./caddy-apply-error";
import { DefaultResponseValidationError } from "./caddy-default-response";
import {
  encryptDnsProviderSettingCredentials,
  redactDnsProviderSettingsForApi,
  redactLegacyCloudflareSettingsForApi,
} from "./dns-providers";
import {
  assertSettingsPayloadSize,
  SettingsValidationError,
  validateSettingsGroup,
} from "./settings-validation";
import { withSettingsUpdateLock } from "./settings-update-lock";
import { logAuditEvent } from "./audit";
import { assertSettingsWriteAllowed } from "./access-scope";
import type { Access } from "./permissions";
import { readGlobalWafExclusionRows, restoreGlobalWafExclusionRows } from "./models/waf-exclusion-mirror";
import { ApiClientError, ApiValidationError } from "./api-errors";

export type SettingsHandler = {
  read: () => Promise<unknown>;
  save: (data: never) => Promise<void>;
  storageKey: string;
  applyCaddy?: boolean;
  /** Audit summary recorded after a successful update. */
  audit?: string;
};

export const SETTINGS_HANDLERS: Record<string, SettingsHandler> = {
  general: { read: getGeneralSettings, save: saveGeneralSettings as (data: never) => Promise<void>, storageKey: "general", applyCaddy: true },
  acme: { read: getAcmeSettings, save: saveAcmeSettings as (data: never) => Promise<void>, storageKey: "acme", applyCaddy: true },
  cloudflare: { read: getCloudflareSettings, save: saveCloudflareSettings as (data: never) => Promise<void>, storageKey: "cloudflare", applyCaddy: true },
  authentik: { read: getAuthentikSettings, save: saveAuthentikSettings as (data: never) => Promise<void>, storageKey: "authentik", applyCaddy: true },
  "forward-auth": { read: getForwardAuthSettings, save: saveForwardAuthSettings as (data: never) => Promise<void>, storageKey: "forward_auth" },
  metrics: { read: getMetricsSettings, save: saveMetricsSettings as (data: never) => Promise<void>, storageKey: "metrics", applyCaddy: true },
  logging: { read: getLoggingSettings, save: saveLoggingSettings as (data: never) => Promise<void>, storageKey: "logging", applyCaddy: true },
  dns: { read: getDnsSettings, save: saveDnsSettings as (data: never) => Promise<void>, storageKey: "dns", applyCaddy: true },
  "dns-provider": { read: getDnsProviderSettings, save: saveDnsProviderSettings as (data: never) => Promise<void>, storageKey: "dns_provider", applyCaddy: true },
  "upstream-dns": { read: getUpstreamDnsResolutionSettings, save: saveUpstreamDnsResolutionSettings as (data: never) => Promise<void>, storageKey: "upstream_dns_resolution", applyCaddy: true },
  geoblock: { read: getGeoBlockSettings, save: saveGeoBlockSettings as (data: never) => Promise<void>, storageKey: "geoblock", applyCaddy: true },
  // Saved with the caller as author of exclusion records the legacy excluded_rule_ids list adds.
  waf: { read: getWafSettings, save: saveWafSettings as (data: never) => Promise<void>, storageKey: "waf", applyCaddy: true, audit: "Updated the global WAF settings" },
  "error-pages": { read: getErrorPagesSettings, save: saveErrorPagesSettings as (data: never) => Promise<void>, storageKey: "error_pages", applyCaddy: true },
  "default-response": {
    read: async () => (await getDefaultResponseSettings()) ?? { mode: "caddy" },
    save: saveDefaultResponseSettings as (data: never) => Promise<void>,
    storageKey: "default_response",
    applyCaddy: true,
  },
  "response-headers": {
    read: async () => (await getResponseHeadersSettings()) ?? { set: {}, remove: [] },
    save: saveResponseHeadersSettings as (data: never) => Promise<void>,
    storageKey: "response_headers",
    applyCaddy: true,
  },
  "trusted-proxies": { read: getTrustedProxiesSettings, save: saveTrustedProxiesSettings as (data: never) => Promise<void>, storageKey: "trusted_proxies", applyCaddy: true },
  "rate-limit": {
    read: async () => (await getRateLimitSettings()) ?? { enabled: false, rules: [], allowlist: [] },
    save: saveRateLimitSettings as (data: never) => Promise<void>,
    storageKey: "rate_limit",
    applyCaddy: true,
    audit: "Updated rate limiting defaults",
  },
};

/** Global settings groups readable with `settings:read` (`waf` belongs to `waf:read`). */
export const READABLE_GLOBAL_SETTINGS_GROUPS = [
  "general",
  "acme",
  "geoblock",
  "rate-limit",
  "response-headers",
  "trusted-proxies",
  "error-pages",
  "default-response",
  "logging",
  "metrics",
  "dns",
  "dns-provider",
  "upstream-dns",
  "forward-auth",
  "authentik",
  "cloudflare",
] as const;

/** Non-credential global settings groups writable with `settings:write`. */
export const WRITABLE_NON_CREDENTIAL_SETTINGS_GROUPS = [
  "general",
  "acme",
  "geoblock",
  "rate-limit",
  "response-headers",
  "trusted-proxies",
  "error-pages",
  "default-response",
  "logging",
  "metrics",
  "dns",
  "upstream-dns",
  "forward-auth",
  "authentik",
] as const;

/** A settings update failed to apply to Caddy (and was rolled back when possible). */
export class SettingsApplyError extends Error {
  readonly status: 500 | 502;
  readonly cause: unknown;

  constructor(message: string, status: 500 | 502, cause: unknown) {
    super(message);
    this.name = "SettingsApplyError";
    this.status = status;
    this.cause = cause;
  }
}

export function isSensitiveSettingsGroup(group: string): boolean {
  return group === "cloudflare" || group === "dns-provider";
}

/** Reads one settings group, redacting credentials for API/MCP boundaries. */
export async function readSettingsGroup(group: string): Promise<unknown> {
  const handler = SETTINGS_HANDLERS[group];
  if (!handler) {
    throw new ApiClientError("Unknown settings group", 404);
  }

  const settings = await handler.read();
  if (group === "cloudflare" && settings) {
    return redactLegacyCloudflareSettingsForApi(settings as CloudflareSettings);
  }
  if (group === "dns-provider" && settings) {
    return redactDnsProviderSettingsForApi(settings as DnsProviderSettings);
  }
  return settings ?? {};
}

/**
 * Validates, stores, applies and audits one settings group under the cluster
 * settings-update lock, rolling back the DB state if Caddy rejects the config.
 */
export async function updateSettingsGroup(
  group: string,
  input: Record<string, unknown>,
  options: {
    actorUserId: number | null;
    access?: Access | null;
    onApplyError?: (label: string, error: unknown) => void;
  }
): Promise<void> {
  if (options.access) assertSettingsWriteAllowed(options.access, group, input);

  try {
    assertSettingsPayloadSize(input);
  } catch (error) {
    if (error instanceof SettingsValidationError) {
      throw new ApiValidationError(error.message);
    }
    throw error;
  }

  const handler = SETTINGS_HANDLERS[group];
  if (!handler) {
    throw new ApiClientError("Unknown settings group", 404);
  }

  let validated: unknown;
  try {
    validated = validateSettingsGroup(group, input, {
      previousWaf: group === "waf" ? await getWafSettings() : null,
    });
  } catch (error) {
    if (error instanceof SettingsValidationError || error instanceof DefaultResponseValidationError) {
      throw new ApiValidationError(error.message);
    }
    throw error;
  }

  await withSettingsUpdateLock(async () => {
    // Preserve the exact local stored value (including encrypted credentials),
    // rather than the effective or redacted GET representation, for rollback.
    const previousValue = await getSetting<unknown>(handler.storageKey);
    // The WAF settings' excluded_rule_ids write exclusion records too; a
    // failed apply restores them with the setting.
    const previousExclusions = group === "waf" ? await readGlobalWafExclusionRows() : null;
    // Provider credentials are stored encrypted, as the dashboard form does.
    const toSave = group === "dns-provider" ? encryptDnsProviderSettingCredentials(validated) : validated;
    if (group === "waf") await saveWafSettings(toSave as never, { actorUserId: options.actorUserId });
    else await handler.save(toSave as never);

    if (handler.applyCaddy) {
      try {
        await applyCaddyConfig();
      } catch (applyError) {
        options.onApplyError?.("Caddy settings apply failed", applyError);
        try {
          if (previousValue === null || previousValue === undefined) {
            await clearSetting(handler.storageKey);
          } else {
            await setSetting(handler.storageKey, previousValue);
          }
          if (previousExclusions) await restoreGlobalWafExclusionRows(previousExclusions);
        } catch (rollbackError) {
          options.onApplyError?.("Settings rollback failed", rollbackError);
          throw new SettingsApplyError(
            "Failed to apply Caddy configuration and roll back settings",
            500,
            rollbackError
          );
        }

        // Caddy's load is atomic, but a failure may also happen after load while
        // synchronizing instances. Best-effort reapply confirms the active
        // configuration matches the restored database state.
        try {
          await applyCaddyConfig();
        } catch (restoreApplyError) {
          options.onApplyError?.("Previous Caddy settings reapply failed", restoreApplyError);
        }

        // Why Caddy refused them, when its answer says (a known reason, or where the problem is).
        const detail = caddyRejectionDetail(applyError, { withHost: true });
        throw new SettingsApplyError(
          `Failed to apply Caddy configuration; settings were rolled back${detail ? `: ${detail}` : ""}`,
          502,
          applyError
        );
      }
    }

    if (handler.audit) {
      await logAuditEvent({
        userId: options.actorUserId,
        action: "update",
        entityType: "setting",
        summary: handler.audit,
        data: toSave,
      });
    }
  });
}
