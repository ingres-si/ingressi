import { describe, expect, it } from "vitest";
import {
  CONFIG_TABLES,
  CONFIG_TABLES_ADDED_LATER,
  emptyConfigContent,
  mapConfigSecrets,
} from "@/src/lib/config-content";
import { diffConfigContent } from "@/ee/config-history/diff";
import {
  canonicalSyncContent,
  syncContentFingerprint,
} from "@/src/lib/instance-sync-fingerprint";
import {
  normalizeSyncPayload,
  syncPayloadValidationError,
} from "@/src/lib/instance-sync-validation";
import type { SyncPayload } from "@/src/lib/instance-sync";
import { encryptSecret } from "@/src/lib/secret";

describe("configVariables cross-cutting integrations", () => {
  it("registers configVariables in CONFIG_TABLES with encrypted secretValue and added-later fingerprint guard", () => {
    expect(CONFIG_TABLES.configVariables.secretColumns).toEqual({ secretValue: "encrypted" });
    expect(CONFIG_TABLES.configVariables.attributionColumns).toEqual(["createdBy"]);
    expect(CONFIG_TABLES_ADDED_LATER.has("configVariables")).toBe(true);
  });

  it("seals only secretValue in mapConfigSecrets while leaving plain variable value intact", () => {
    const content = emptyConfigContent();
    const enc = encryptSecret("top-secret-value");
    content.tables.configVariables = [
      {
        id: 1,
        name: "APP_ENV",
        isSecret: false,
        value: "production",
        secretValue: null,
        description: null,
        createdBy: null,
        createdAt: "2026-01-01T00:00:00.000Z",
        updatedAt: "2026-01-01T00:00:00.000Z",
      },
      {
        id: 2,
        name: "API_TOKEN",
        isSecret: true,
        value: null,
        secretValue: enc,
        description: null,
        createdBy: null,
        createdAt: "2026-01-01T00:00:00.000Z",
        updatedAt: "2026-01-01T00:00:00.000Z",
      },
    ];

    const mapped = mapConfigSecrets(content, () => "pp:v1:sealed");
    expect(mapped.tables.configVariables[0].value).toBe("production");
    expect(mapped.tables.configVariables[0].secretValue).toBeNull();
    expect(mapped.tables.configVariables[1].secretValue).toBe("pp:v1:sealed");
  });

  it("masks secretValue in config-history diffs while showing plain variable changes", () => {
    const before = emptyConfigContent();
    const after = emptyConfigContent();
    before.tables.configVariables = [
      {
        id: 1,
        name: "APP_ENV",
        isSecret: false,
        value: "staging",
        secretValue: null,
        description: null,
        createdBy: null,
        createdAt: "2026-01-01T00:00:00.000Z",
        updatedAt: "2026-01-01T00:00:00.000Z",
      },
      {
        id: 2,
        name: "API_TOKEN",
        isSecret: true,
        value: null,
        secretValue: encryptSecret("old-secret-value"),
        description: null,
        createdBy: null,
        createdAt: "2026-01-01T00:00:00.000Z",
        updatedAt: "2026-01-01T00:00:00.000Z",
      },
    ];
    after.tables.configVariables = [
      { ...before.tables.configVariables[0], value: "production" },
      { ...before.tables.configVariables[1], secretValue: encryptSecret("new-secret-value") },
    ];

    const diff = diffConfigContent(before, after);
    const entity = diff.entities.find((entry) => entry.entity === "configVariables");
    expect(entity).toBeDefined();
    expect(entity!.changed).toHaveLength(2);
    const plainDiff = entity!.changed.find((item) => item.id === 1)!;
    const secretDiff = entity!.changed.find((item) => item.id === 2)!;
    expect(plainDiff.changes).toEqual([{ path: "value", before: "staging", after: "production" }]);
    expect(secretDiff.changes).toEqual([{ path: "secretValue", secret: true }]);
    expect(JSON.stringify(diff)).not.toContain("old-secret-value");
    expect(JSON.stringify(diff)).not.toContain("new-secret-value");
  });

  it("includes configVariables in sync fingerprint only when non-empty", () => {
    const token = "sync-token-0123456789abcdef0123456789abcdef";
    const withoutKey = { settings: {}, data: { proxyHosts: [] } };
    const withEmpty = { settings: {}, data: { proxyHosts: [], configVariables: [] } };
    const withRow = {
      settings: {},
      data: {
        proxyHosts: [],
        configVariables: [{ id: 1, name: "A", isSecret: false, value: "1", secretValue: null }],
      },
    };
    expect(canonicalSyncContent(withoutKey)).toBe(canonicalSyncContent(withEmpty));
    expect(syncContentFingerprint(withRow, token)).not.toBe(syncContentFingerprint(withoutKey, token));
  });

  it("validates optional configVariables rows in sync payloads", () => {
    const basePayload: SyncPayload = {
      generated_at: "2026-01-01T00:00:00.000Z",
      settings: {
        general: null,
        acme: null,
        cloudflare: null,
        dns_provider: null,
        authentik: null,
        metrics: null,
        logging: null,
        dns: null,
        upstream_dns_resolution: null,
        waf: null,
        geoblock: null,
        error_pages: null,
        trusted_proxies: null,
      },
      data: {
        certificates: [],
        caCertificates: [],
        issuedClientCertificates: [],
        accessLists: [],
        accessListEntries: [],
        proxyHosts: [],
        configVariables: [
          {
            id: 1,
            name: "API_KEY",
            isSecret: true,
            value: null,
            secretValue: "sealed-or-plain",
            description: null,
            createdBy: null,
            createdAt: "2026-01-01T00:00:00.000Z",
            updatedAt: "2026-01-01T00:00:00.000Z",
          },
        ],
      },
    };
    expect(syncPayloadValidationError(basePayload)).toBeNull();
    expect(normalizeSyncPayload({ ...basePayload, data: { ...basePayload.data, configVariables: undefined } }).data.configVariables).toEqual([]);

    const badSecret = {
      ...basePayload,
      data: {
        ...basePayload.data,
        configVariables: [
          { ...basePayload.data.configVariables![0], value: "leaked" },
        ],
      },
    };
    expect(syncPayloadValidationError(badSecret)).toMatch(/must not carry a plain value/);

    const badName = {
      ...basePayload,
      data: {
        ...basePayload.data,
        configVariables: [
          { ...basePayload.data.configVariables![0], name: "123-invalid" },
        ],
      },
    };
    expect(syncPayloadValidationError(badName)).toMatch(/invalid name/);
  });
});
