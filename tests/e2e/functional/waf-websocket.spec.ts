/**
 * WebSockets behind the WAF.
 *
 * Issue #195: Coraza's response wrapper used to break the `101 Switching
 * Protocols` connection hijack, corrupting the handshake into a raw "HTTP/0.9"
 * response, so upgrade requests were routed around the WAF. coraza-caddy now
 * passes the handshake and the hijack through, and the WAF inspects every
 * request, upgrade handshakes included.
 *
 * Upstream: traefik/whoami exposes a WebSocket echo endpoint at /echo.
 * Domain: func-waf-ws.test
 */
import { test, expect } from '@playwright/test';
import { createProxyHost } from '../../helpers/proxy-api';
import { httpGet, waitForRoute, wsEcho, wsHandshake } from '../../helpers/http';

const DOMAIN = 'func-waf-ws.test';

test.describe.serial('WAF + WebSocket', () => {
  test('setup: create proxy host with WAF enabled, websocket-capable upstream', async ({ page }) => {
    await createProxyHost(page, {
      name: 'Functional WAF WebSocket Test',
      domain: DOMAIN,
      upstream: 'whoami-server:80',
      enableWaf: true,
    });
    await waitForRoute(DOMAIN);
  });

  test('WebSocket upgrade through WAF returns 101 Switching Protocols (not mangled HTTP/0.9)', async () => {
    const res = await wsHandshake(DOMAIN, '/echo');
    // The bug produced statusCode 0 (no parseable HTTP status line) or a closed
    // connection with raw body. A correct handshake yields 101.
    expect(res.statusCode, `handshake response: ${JSON.stringify(res.raw)}`).toBe(101);
    expect(res.statusLine).toMatch(/HTTP\/1\.1 101/);
    expect(res.headers['upgrade']?.toLowerCase()).toBe('websocket');
    expect(res.headers['connection']?.toLowerCase()).toContain('upgrade');
    expect(res.headers['sec-websocket-accept']).toBeTruthy();
  });

  test('ordinary HTTP request through the same WAF host still passes', async () => {
    const res = await httpGet(DOMAIN, '/');
    expect(res.status).toBe(200);
  });

  test('messages flow over a WebSocket through the WAF', async () => {
    const res = await wsEcho(DOMAIN, '/echo', 'ingressi-waf-ws');
    expect(res.statusCode).toBe(101);
    expect(res.message).toBe('ingressi-waf-ws');
  });

  test('WAF blocks attacks on the same host', async () => {
    // XSS <script> tag — CRS rule 941xxx.
    const res = await httpGet(DOMAIN, '/page?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E');
    expect(res.status).toBe(403);
  });

  test('requests with WebSocket upgrade headers are inspected too', async () => {
    const upgrade = { Connection: 'Upgrade', Upgrade: 'websocket' };
    for (const path of ['/page?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', "/?id=1%27%20OR%201%3D1--"]) {
      const res = await httpGet(DOMAIN, path, upgrade);
      expect(res.status, path).toBe(403);
    }
  });

  test('a WebSocket handshake carrying an attack is blocked', async () => {
    const res = await wsHandshake(DOMAIN, '/echo?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E');
    expect(res.statusCode, `handshake response: ${JSON.stringify(res.raw)}`).toBe(403);
  });
});
