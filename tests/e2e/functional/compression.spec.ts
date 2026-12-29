/**
 * Functional tests: per-host response compression (issue #434) enforced by real Caddy.
 *
 * Proxies to whoami-server:80 and sends a >1 KiB X-Pad header so the plain-text
 * response exceeds Caddy's 512-byte minimum compression length. Uses raw Node HTTP
 * buffers so gzip/zstd payloads are not corrupted by UTF-8 decoding.
 *
 * Domain: func-compression.test
 */
import http from "node:http";
import zlib from "node:zlib";
import { resolve } from "node:path";
import { expect, request as playwrightRequest, test } from "@playwright/test";

const BASE_URL = "http://localhost:3000";
const API = `${BASE_URL}/api/v1`;
const HEADERS = { "Content-Type": "application/json", Origin: BASE_URL };
const DOMAIN = "func-compression.test";
const PAD_MARKER = `CPM_COMPRESS_${"A".repeat(1024)}`;

type RawResponse = {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
};

function httpGetRaw(domain: string, acceptEncoding: string): Promise<RawResponse> {
  return new Promise((resolvePromise, rejectPromise) => {
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port: 80,
        path: "/",
        method: "GET",
        headers: {
          Host: domain,
          "Accept-Encoding": acceptEncoding,
          "X-Pad": PAD_MARKER,
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () =>
          resolvePromise({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks),
          })
        );
      }
    );
    req.on("error", rejectPromise);
    req.end();
  });
}

async function waitForContentEncoding(
  domain: string,
  acceptEncoding: string,
  expected: string | undefined,
  timeoutMs = 20_000
): Promise<RawResponse> {
  const deadline = Date.now() + timeoutMs;
  let last: RawResponse | null = null;
  while (Date.now() < deadline) {
    try {
      const res = await httpGetRaw(domain, acceptEncoding);
      last = res;
      if (res.status === 200 && res.headers["content-encoding"] === expected) {
        return res;
      }
    } catch {
      // Caddy may be reloading config.
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(
    `Expected content-encoding=${String(expected)} for ${domain} within ${timeoutMs}ms ` +
      `(last status: ${last?.status ?? 0}, content-encoding: ${String(last?.headers["content-encoding"])})`
  );
}

test.describe.serial("Response compression (encode) — live Caddy", () => {
  let hostId: number | null = null;

  test.beforeAll(async () => {
    const request = await playwrightRequest.newContext({
      storageState: resolve(__dirname, "../../.auth/admin.json"),
    });
    const created = await request.post(`${API}/proxy-hosts`, {
      headers: HEADERS,
      data: {
        name: "Functional Compression Host",
        domains: [DOMAIN],
        upstreams: ["whoami-server:80"],
        sslForced: false,
      },
    });
    expect(created.status()).toBe(201);
    const body = (await created.json()) as { id: number; compression: boolean };
    expect(body.compression).toBe(false);
    hostId = body.id;
    await waitForContentEncoding(DOMAIN, "gzip", undefined);
    await request.dispose();
  });

  test.afterAll(async () => {
    if (hostId === null) return;
    const request = await playwrightRequest.newContext({
      storageState: resolve(__dirname, "../../.auth/admin.json"),
    });
    const deleted = await request.delete(`${API}/proxy-hosts/${hostId}`, {
      headers: HEADERS,
    });
    expect(deleted.status()).toBe(200);
    await request.dispose();
  });

  test("does not compress responses when compression is off (default)", async () => {
    const res = await httpGetRaw(DOMAIN, "gzip");
    expect(res.status).toBe(200);
    expect(res.headers["content-encoding"]).toBeUndefined();
    expect(res.body.toString("utf8")).toContain(PAD_MARKER);
  });

  test("compresses responses with gzip and zstd when enabled, and honors identity", async ({ request }) => {
    const updated = await request.put(`${API}/proxy-hosts/${hostId}`, {
      headers: HEADERS,
      data: { compression: true },
    });
    expect(updated.status()).toBe(200);

    const gzipRes = await waitForContentEncoding(DOMAIN, "gzip", "gzip");
    expect(zlib.gunzipSync(gzipRes.body).toString("utf8")).toContain(PAD_MARKER);

    const zstdRes = await waitForContentEncoding(DOMAIN, "zstd, gzip", "zstd");
    expect(zstdRes.body.length).toBeGreaterThan(0);

    const identityRes = await httpGetRaw(DOMAIN, "identity");
    expect(identityRes.status).toBe(200);
    expect(identityRes.headers["content-encoding"]).toBeUndefined();
    expect(identityRes.body.toString("utf8")).toContain(PAD_MARKER);
  });

  test("stops compressing responses when disabled again", async ({ request }) => {
    const updated = await request.put(`${API}/proxy-hosts/${hostId}`, {
      headers: HEADERS,
      data: { compression: false },
    });
    expect(updated.status()).toBe(200);

    const res = await waitForContentEncoding(DOMAIN, "gzip", undefined);
    expect(res.body.toString("utf8")).toContain(PAD_MARKER);
  });
});
