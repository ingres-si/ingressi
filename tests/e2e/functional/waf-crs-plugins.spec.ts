/**
 * Functional tests: bundled official OWASP CRS rule-exclusion plugins (#149)
 * loaded by real Caddy/Coraza from /etc/caddy/crs-plugins/.
 *
 * Verifies:
 * - PROPFIND to /remote.php/dav/files/alice/ is blocked (403) with plain CRS.
 * - Enabling crs_plugins: ["nextcloud"] allows that WebDAV request (200) while
 *   keeping SQL injection blocked (403).
 * - Adding "phpmyadmin" (which includes an -after.conf file) loads cleanly.
 * - Disabling crs_plugins returns PROPFIND to 403.
 *
 * Domain: func-waf-crs-plugins.test
 */
import http from 'node:http';
import { resolve } from 'node:path';
import { expect, request as playwrightRequest, test } from '@playwright/test';

const BASE_URL = 'http://localhost:3000';
const API = `${BASE_URL}/api/v1`;
const HEADERS = { 'Content-Type': 'application/json', Origin: BASE_URL };
const DOMAIN = 'func-waf-crs-plugins.test';
const WEBDAV_PATH = '/remote.php/dav/files/alice/';
const SQLI_PATH = "/?id=1'%20UNION%20SELECT%201%2C2%2C3--";

function httpRequest(method: string, path: string): Promise<number> {
  return new Promise((resolvePromise, rejectPromise) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: 80,
        path,
        method,
        headers: { Host: DOMAIN, 'User-Agent': 'IngressiE2E/1.0' },
      },
      (res) => {
        res.resume();
        res.on('end', () => resolvePromise(res.statusCode ?? 0));
      }
    );
    req.on('error', rejectPromise);
    req.end();
  });
}

async function waitForHttpStatus(method: string, path: string, expected: number, timeoutMs = 20_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let last = 0;
  while (Date.now() < deadline) {
    try {
      last = await httpRequest(method, path);
      if (last === expected) return;
    } catch {
      // Caddy may be reloading config.
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Expected ${method} ${path} on ${DOMAIN} to return ${expected} (last: ${last})`);
}

test.describe.serial('WAF CRS rule-exclusion plugins — live Caddy', () => {
  let hostId: number | null = null;

  test.beforeAll(async () => {
    const request = await playwrightRequest.newContext({
      storageState: resolve(__dirname, '../../.auth/admin.json'),
    });
    const created = await request.post(`${API}/proxy-hosts`, {
      headers: HEADERS,
      data: {
        name: 'Functional WAF CRS Plugins Host',
        domains: [DOMAIN],
        upstreams: ['whoami-server:80'],
        sslForced: false,
        waf: {
          enabled: true,
          mode: 'On',
          waf_mode: 'override',
          load_owasp_crs: true,
        },
      },
    });
    expect(created.status()).toBe(201);
    hostId = ((await created.json()) as { id: number }).id;
    await waitForHttpStatus('GET', '/', 200);
    await request.dispose();
  });

  test.afterAll(async () => {
    if (hostId === null) return;
    const request = await playwrightRequest.newContext({
      storageState: resolve(__dirname, '../../.auth/admin.json'),
    });
    const deleted = await request.delete(`${API}/proxy-hosts/${hostId}`, { headers: HEADERS });
    expect(deleted.status()).toBe(200);
    await request.dispose();
  });

  test('blocks Nextcloud WebDAV PROPFIND without the plugin', async () => {
    expect(await httpRequest('PROPFIND', WEBDAV_PATH)).toBe(403);
  });

  test('allows Nextcloud WebDAV PROPFIND with nextcloud plugin while still blocking SQLi', async ({ request }) => {
    const updated = await request.put(`${API}/proxy-hosts/${hostId}`, {
      headers: HEADERS,
      data: {
        waf: {
          enabled: true,
          mode: 'On',
          waf_mode: 'override',
          load_owasp_crs: true,
          crs_plugins: ['nextcloud'],
        },
      },
    });
    expect(updated.status()).toBe(200);
    await waitForHttpStatus('PROPFIND', WEBDAV_PATH, 200);
    expect(await httpRequest('GET', SQLI_PATH)).toBe(403);
  });

  test('loads plugins with an after.conf file (phpmyadmin) cleanly alongside nextcloud', async ({ request }) => {
    const updated = await request.put(`${API}/proxy-hosts/${hostId}`, {
      headers: HEADERS,
      data: {
        waf: {
          enabled: true,
          mode: 'On',
          waf_mode: 'override',
          load_owasp_crs: true,
          crs_plugins: ['nextcloud', 'phpmyadmin'],
        },
      },
    });
    expect(updated.status()).toBe(200);
    await waitForHttpStatus('PROPFIND', WEBDAV_PATH, 200);
    expect(await httpRequest('GET', SQLI_PATH)).toBe(403);
  });

  test('rejects unknown/traversal plugin IDs with 400 and leaves the host unaffected', async ({ request }) => {
    const rejected = await request.put(`${API}/proxy-hosts/${hostId}`, {
      headers: HEADERS,
      data: {
        waf: {
          enabled: true,
          mode: 'On',
          waf_mode: 'override',
          load_owasp_crs: true,
          crs_plugins: ['../etc/passwd'],
        },
      },
    });
    expect(rejected.status()).toBe(400);
    expect(await httpRequest('PROPFIND', WEBDAV_PATH)).toBe(200);
    expect(await httpRequest('GET', SQLI_PATH)).toBe(403);
  });

  test('blocks PROPFIND again when plugins are disabled', async ({ request }) => {
    const updated = await request.put(`${API}/proxy-hosts/${hostId}`, {
      headers: HEADERS,
      data: {
        waf: {
          enabled: true,
          mode: 'On',
          waf_mode: 'override',
          load_owasp_crs: true,
          crs_plugins: [],
        },
      },
    });
    expect(updated.status()).toBe(200);
    await waitForHttpStatus('PROPFIND', WEBDAV_PATH, 403);
  });
});
