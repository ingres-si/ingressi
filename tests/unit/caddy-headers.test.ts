import { describe, expect, it } from "vitest";
import {
  applyRequestHeadersToReverseProxy,
  buildResponseHeadersHandler,
  mergeProxyHeaders,
  normalizeProxyHeadersConfig,
  resolveProxyHeaders,
} from "@/src/lib/caddy-headers";
import { emptyVariableStore } from "@/src/lib/config-variables-resolve";

describe("caddy-headers", () => {
  it("normalizes valid request and response headers and drops empty directions", () => {
    expect(normalizeProxyHeadersConfig(null)).toBeNull();
    expect(normalizeProxyHeadersConfig({})).toBeNull();
    expect(normalizeProxyHeadersConfig({ request: {}, response: { set: {}, remove: [] } })).toBeNull();
    expect(
      normalizeProxyHeadersConfig({
        request: { set: { "X-Env": " prod " }, remove: [" X-Debug "] },
        response: { set: { "Cache-Control": "no-store" }, remove: ["Server"] },
      })
    ).toEqual({
      request: { set: { "X-Env": "prod" }, remove: ["X-Debug"] },
      response: { set: { "Cache-Control": "no-store" }, remove: ["Server"] },
    });
  });

  it("allows Host in request headers but rejects Host in response headers", () => {
    expect(
      normalizeProxyHeadersConfig({ request: { set: { Host: "internal.example" } } })
    ).toEqual({ request: { set: { Host: "internal.example" } } });
    expect(() =>
      normalizeProxyHeadersConfig({ response: { set: { Host: "bad" } } })
    ).toThrow(/cannot be set or removed/);
  });

  it("rejects hop-by-hop headers, duplicates, and control characters", () => {
    expect(() =>
      normalizeProxyHeadersConfig({ request: { set: { Connection: "close" } } })
    ).toThrow(/cannot be set or removed/);
    expect(() =>
      normalizeProxyHeadersConfig({ response: { remove: ["Transfer-Encoding"] } })
    ).toThrow(/cannot be set or removed/);
    expect(() =>
      normalizeProxyHeadersConfig({
        request: { set: { "X-Test": "1" }, remove: ["x-test"] },
      })
    ).toThrow(/more than once/);
    expect(() =>
      normalizeProxyHeadersConfig({ request: { set: { "X-Test": "a\r\nb" } } })
    ).toThrow(/invalid header value/);
    for (const internalHeader of [
      "X-Ingressi-Forward-Auth-Proof",
      "X-Ingressi-Proxy-Host-Id",
      "X-CPM-Forward-Auth-Proof",
      "X-CPM-Proxy-Host-Id",
      "X-Ingressi-Gate-Token",
    ]) {
      expect(() =>
        normalizeProxyHeadersConfig({ request: { set: { [internalHeader]: "spoof" } } })
      ).toThrow(/cannot be set or removed/);
      expect(() =>
        normalizeProxyHeadersConfig({ request: { remove: [internalHeader] } })
      ).toThrow(/cannot be set or removed/);
    }
  });

  it("rejects request-header/cookie reflection and secret placeholders in response headers", () => {
    expect(() =>
      normalizeProxyHeadersConfig({
        response: { set: { "X-Leak": "{http.request.cookie.session}" } },
      })
    ).toThrow(/cannot copy request headers or cookies/);
    expect(() =>
      normalizeProxyHeadersConfig({
        response: { set: { "X-Leak": "{http.request.header.Authorization}" } },
      })
    ).toThrow(/cannot copy request headers or cookies/);
    expect(() =>
      normalizeProxyHeadersConfig({
        response: { set: { "X-Leak": "{{secret.API_KEY}}" } },
      })
    ).toThrow(/secret placeholders are not allowed in response headers/);
  });

  it("merges host and path headers case-insensitively with path winning", () => {
    const merged = mergeProxyHeaders(
      {
        request: { set: { "X-Mode": "host", "X-Keep": "1" }, remove: ["X-Drop-Host"] },
        response: { set: { "X-Resp": "host", "X-Remove-Me": "yes" }, remove: ["Server"] },
      },
      {
        request: { set: { "x-mode": "path", "X-Drop-Host": "restored" }, remove: ["x-keep"] },
        response: { set: { "x-resp": "path", Server: "custom" }, remove: ["x-remove-me"] },
      }
    );

    expect(merged).toEqual({
      request: {
        set: { "x-mode": "path", "X-Drop-Host": "restored" },
        remove: ["x-keep"],
      },
      response: {
        set: { "x-resp": "path", Server: "custom" },
        remove: ["x-remove-me"],
      },
    });
  });

  it("resolves variables/secrets, re-checks control chars and reflection, and escapes host placeholders", () => {
    const store = {
      vars: new Map([
        ["ENV", "staging"],
        ["HOST_PH", "{env.SESSION_SECRET}"],
        ["BAD_CR", "ok\r\ninjected"],
        ["BAD_REFLECT", "{http.request.cookie.auth}"],
      ]),
      secrets: new Map([["TOKEN", "s3cr3t"]]),
    };

    const resolved = resolveProxyHeaders(
      {
        request: { set: { Authorization: "Bearer {{secret.TOKEN}}", "X-Env": "{{var.ENV}} {{var.HOST_PH}}" } },
        response: { set: { "X-Env": "{{var.ENV}}", "X-Lit": "{{var.HOST_PH}}" } },
      },
      store,
      "test host"
    );

    expect(resolved).toEqual({
      request: {
        set: {
          Authorization: "Bearer s3cr3t",
          "X-Env": "staging \\{env.SESSION_SECRET}",
        },
      },
      response: {
        set: {
          "X-Env": "staging",
          "X-Lit": "\\{env.SESSION_SECRET}",
        },
      },
    });

    expect(() =>
      resolveProxyHeaders({ request: { set: { "X-Bad": "{{var.BAD_CR}}" } } }, store)
    ).toThrow(/control characters/);
    expect(() =>
      resolveProxyHeaders({ response: { set: { "X-Bad": "{{var.BAD_REFLECT}}" } } }, store)
    ).toThrow(/cannot copy request headers or cookies/);
    expect(() =>
      resolveProxyHeaders({ response: { set: { "X-Bad": "{{secret.TOKEN}}" } } }, emptyVariableStore())
    ).toThrow(/not allowed/);
  });

  it("applies request headers onto reverse_proxy respecting explicit Host overrides", () => {
    const handler1: Record<string, unknown> = { handler: "reverse_proxy", upstreams: [{ dial: "app:80" }] };
    applyRequestHeadersToReverseProxy(
      handler1,
      { set: { "X-A": "1" }, remove: ["X-B"] },
      true
    );
    expect(handler1.headers).toEqual({
      request: { set: { Host: ["{http.request.host}"], "X-A": ["1"] }, delete: ["X-B"] },
    });

    const handler2: Record<string, unknown> = { handler: "reverse_proxy", upstreams: [{ dial: "app:80" }] };
    applyRequestHeadersToReverseProxy(handler2, { set: { host: "override.internal" } }, true);
    expect(handler2.headers).toEqual({
      request: { set: { host: ["override.internal"] } },
    });
  });

  it("emits deferred response headers handler", () => {
    expect(buildResponseHeadersHandler(null)).toBeNull();
    expect(
      buildResponseHeadersHandler({ set: { "X-A": "1" }, remove: ["Server"] })
    ).toEqual({
      handler: "headers",
      response: {
        set: { "X-A": ["1"] },
        delete: ["Server"],
        deferred: true,
      },
    });
  });
});
