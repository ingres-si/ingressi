import { describe, expect, it } from "vitest";
import { assertProxyHostWriteAllowed, ScopeError } from "@/src/lib/access-scope";
import { adminAccess, builtInAccess, type Access } from "@/src/lib/permissions";
import type { ProxyHost } from "@/src/lib/models/proxy-hosts";

function makeEditorAccess(): Access {
  const base = builtInAccess(2, "viewer");
  return {
    ...base,
    permissions: new Set(["proxy_hosts:read", "proxy_hosts:write"]),
  };
}

function makeHost(overrides: Partial<ProxyHost> = {}): ProxyHost {
  return {
    id: 1,
    name: "Test Host",
    domains: ["app.example.test"],
    upstreams: ["backend:8080"],
    certificateId: null,
    accessListId: null,
    sslForced: false,
    hstsEnabled: false,
    hstsSubdomains: false,
    preserveHostHeader: true,
    skipHttpsHostnameValidation: false,
    compression: false,
    enabled: true,
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
    customReverseProxyJson: null,
    customPreHandlersJson: null,
    authentik: null,
    loadBalancer: null,
    dnsResolver: null,
    upstreamDnsResolution: null,
    geoblock: null,
    geoblockMode: "merge",
    waf: null,
    mtls: null,
    ingressiForwardAuth: null,
    forwardAuth: null,
    redirects: [],
    rewrite: null,
    locationRules: [],
    pathAllows: [],
    pathBlocks: [],
    pathAccessLists: [],
    pathRewrites: [],
    errorPages: [],
    rateLimit: null,
    headers: null,
    tags: [],
    ...overrides,
  };
}

describe("access-scope secret header guards", () => {
  const editor = makeEditorAccess();
  const admin = adminAccess(1);

  it("blocks non-admins from adding secret references in host or path headers", async () => {
    await expect(
      assertProxyHostWriteAllowed(
        editor,
        { headers: { request: { set: { "X-Api-Key": "{{secret.TOKEN}}" } } } },
        null
      )
    ).rejects.toBeInstanceOf(ScopeError);

    await expect(
      assertProxyHostWriteAllowed(
        editor,
        {
          locationRules: [
            {
              path: "/api/*",
              inheritUpstreams: true,
              headers: { request: { set: { "X-Api-Key": "{{secret.TOKEN}}" } } },
            },
          ],
        },
        null
      )
    ).rejects.toBeInstanceOf(ScopeError);
  });

  it("blocks non-admins from moving a secret header from host to a path route", async () => {
    const existing = makeHost({
      headers: { request: { set: { "X-Api-Key": "{{secret.TOKEN}}" } } },
      locationRules: [
        {
          path: "/other/*",
          inheritUpstreams: false,
          upstreams: ["other:9090"],
          loadBalancer: null,
          stripPrefix: null,
          headers: null,
        },
      ],
    });

    await expect(
      assertProxyHostWriteAllowed(
        editor,
        {
          headers: null,
          locationRules: [
            {
              path: "/other/*",
              upstreams: ["other:9090"],
              headers: { request: { set: { "X-Api-Key": "{{secret.TOKEN}}" } } },
            },
          ],
        },
        existing
      )
    ).rejects.toThrow(/reference secrets/);
  });

  it("blocks non-admins from adding a destination to a host carrying secret headers", async () => {
    const existing = makeHost({
      headers: { request: { set: { "X-Api-Key": "{{secret.TOKEN}}" } } },
    });

    await expect(
      assertProxyHostWriteAllowed(
        editor,
        { upstreams: ["backend:8080", "attacker:9999"] },
        existing
      )
    ).rejects.toThrow(/add a destination/);
  });

  it("allows non-admins to keep unchanged secret headers while editing plain fields", async () => {
    const existing = makeHost({
      headers: { request: { set: { "X-Api-Key": "{{secret.TOKEN}}" } } },
    });

    await expect(
      assertProxyHostWriteAllowed(
        editor,
        {
          name: "Renamed",
          headers: { request: { set: { "X-Api-Key": "{{secret.TOKEN}}", "X-Env": "{{var.ENV}}" } } },
        },
        existing
      )
    ).resolves.toBeUndefined();
  });

  it("allows admins unconditionally", async () => {
    await expect(
      assertProxyHostWriteAllowed(
        admin,
        {
          headers: { request: { set: { "X-Api-Key": "{{secret.TOKEN}}" } } },
          upstreams: ["attacker:9999"],
        },
        null
      )
    ).resolves.toBeUndefined();
  });
});

describe("access-scope CRS plugins guard", () => {
  const editor = makeEditorAccess();
  const wafEditor: Access = {
    ...editor,
    permissions: new Set(["proxy_hosts:read", "proxy_hosts:write", "waf:write"]),
  };
  const admin = adminAccess(1);

  it("blocks non-admins without waf:write from setting, changing, removing, or corrupting crs_plugins", async () => {
    await expect(
      assertProxyHostWriteAllowed(editor, { waf: { enabled: true, crs_plugins: ["nextcloud"] } }, null)
    ).rejects.toThrow(/CRS plugins needs the waf:write permission/);

    const existing = makeHost({ waf: { enabled: true, load_owasp_crs: true, crs_plugins: ["nextcloud"] } });
    await expect(
      assertProxyHostWriteAllowed(editor, { waf: { enabled: true, crs_plugins: ["wordpress"] } }, existing)
    ).rejects.toBeInstanceOf(ScopeError);
    await expect(
      assertProxyHostWriteAllowed(editor, { waf: { enabled: true, crs_plugins: [] } }, existing)
    ).rejects.toBeInstanceOf(ScopeError);
    await expect(
      assertProxyHostWriteAllowed(editor, { waf: { enabled: true, crs_plugins: ["../evil" as never] } }, existing)
    ).rejects.toBeInstanceOf(ScopeError);
    await expect(
      assertProxyHostWriteAllowed(editor, { waf: { enabled: true, crs_plugins: "nextcloud" as never } }, existing)
    ).rejects.toBeInstanceOf(ScopeError);
  });

  it("allows non-admins without waf:write to edit unrelated fields or keep equivalent plugins", async () => {
    const existing = makeHost({
      waf: { enabled: true, load_owasp_crs: true, crs_plugins: ["nextcloud", "wordpress"] },
    });

    await expect(
      assertProxyHostWriteAllowed(editor, { name: "Renamed" }, existing)
    ).resolves.toBeUndefined();

    await expect(
      assertProxyHostWriteAllowed(
        editor,
        { waf: { enabled: true, load_owasp_crs: true, crs_plugins: ["wordpress", "nextcloud"] } },
        existing
      )
    ).resolves.toBeUndefined();
  });

  it("allows users with waf:write and admins to set, change, and clear crs_plugins", async () => {
    const existing = makeHost({ waf: { enabled: true, load_owasp_crs: true, crs_plugins: ["nextcloud"] } });

    await expect(
      assertProxyHostWriteAllowed(wafEditor, { waf: { enabled: true, crs_plugins: ["nextcloud", "phpmyadmin"] } }, existing)
    ).resolves.toBeUndefined();
    await expect(
      assertProxyHostWriteAllowed(wafEditor, { waf: { enabled: true, crs_plugins: [] } }, existing)
    ).resolves.toBeUndefined();
    await expect(
      assertProxyHostWriteAllowed(admin, { waf: { enabled: true, crs_plugins: ["drupal"] } }, null)
    ).resolves.toBeUndefined();
  });
});
