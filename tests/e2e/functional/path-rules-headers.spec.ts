/**
 * Functional + UI E2E tests for Issue #430:
 * - Host-level request & response headers (set and remove)
 * - Per-path prefix stripping (`stripPrefix`), evaluated after WAF/access/auth
 * - Per-path upstream inheritance (`inheritUpstreams: true`)
 * - Per-path request & response headers overriding host-level headers
 *   (including deferred response header merging)
 * - Custom-upstream path route alongside an inherited-upstream path route
 * - Host editor UI persistence across reloads
 *
 * Domain: func-path-headers.test
 */
import { test, expect } from '@playwright/test';
import {
  fillHostBasics,
  openCreateHostDialog,
  openEditorSection,
  openHostEditor,
  saveHostEditor,
  setEditorSwitch,
} from '../../helpers/proxy-api';
import { httpGet, waitForBody, waitForRoute } from '../../helpers/http';

const DOMAIN = 'func-path-headers.test';
const API_ORIGIN = 'http://localhost:3000';

test.describe.serial('Issue #430: Path-based rules and headers', () => {
  let hostId: number | null = null;

  test.afterAll(async ({ browser }) => {
    if (!hostId) return;
    const context = await browser.newContext();
    const page = await context.newPage();
    try {
      await page.request.delete(`${API_ORIGIN}/api/v1/proxy-hosts/${hostId}`, {
        headers: { Origin: API_ORIGIN },
      });
    } finally {
      await context.close();
    }
  });

  test('creates host via UI with host headers, inherited strip-prefix route, and custom upstream route', async ({ page }) => {
    await openCreateHostDialog(page);
    await fillHostBasics(page, {
      name: 'Issue 430 Path Headers Test',
      domain: DOMAIN,
      upstream: 'whoami-server:80',
    });

    // Add Route 1: /v1/* -> inherit host upstream, strip /v1, override request + response headers
    await page.locator('#f-routes').getByRole('button', { name: 'Add route' }).click();
    await page.locator('#f-route-0-path').fill('/v1/*');
    await page.locator('#f-route-0-strip').fill('/v1');
    await page.locator('#f-route-0-inherit').click();
    await page.locator('#f-route-0-hdr-toggle').click();

    await page.locator('#f-route-0-hdr-req-set-0-name').count();
    await page.locator('#route-panel-' + (await page.locator('[id^="route-panel-"]').nth(0).getAttribute('id'))!.replace('route-panel-', ''))
      .getByRole('button', { name: 'Add request header' }).click();
    await page.locator('#f-route-0-hdr-req-set-0-name').fill('X-Scope');
    await page.locator('#f-route-0-hdr-req-set-0-val').fill('path-v1');

    const route0Panel = page.locator('[id^="route-panel-"]').nth(0);
    await route0Panel.getByLabel('Remove request headers').fill('X-Client-Drop-Path');
    await route0Panel.getByLabel('Remove request headers').press('Enter');

    await route0Panel.getByRole('button', { name: 'Add response header' }).click();
    await page.locator('#f-route-0-hdr-res-set-0-name').fill('X-Resp-Scope');
    await page.locator('#f-route-0-hdr-res-set-0-val').fill('override-v1');

    await route0Panel.getByLabel('Remove response headers').fill('X-Resp-Remove-On-Path');
    await route0Panel.getByLabel('Remove response headers').press('Enter');

    // Add Route 2: /echo/* -> custom upstream echo-server-2:8080, strip /echo, custom response header
    await page.locator('#f-routes').getByRole('button', { name: 'Add route' }).click();
    await page.locator('#f-route-1-path').fill('/echo/*');
    await page.locator('#f-route-1-strip').fill('/echo');
    await page.locator('#f-route-1-up-0').fill('echo-server-2:8080');
    await page.locator('#f-route-1-hdr-toggle').click();
    const route1Panel = page.locator('[id^="route-panel-"]').nth(1);
    await route1Panel.getByRole('button', { name: 'Add response header' }).click();
    await page.locator('#f-route-1-hdr-res-set-0-name').fill('X-Custom-Backend');
    await page.locator('#f-route-1-hdr-res-set-0-val').fill('echo-2');

    // Host-level headers
    await openEditorSection(page, 'Headers');
    const hostHeadersCard = page.locator('#host-headers');
    await hostHeadersCard.getByRole('button', { name: 'Add request header' }).click();
    await page.locator('#f-host-hdr-req-set-0-name').fill('X-Scope');
    await page.locator('#f-host-hdr-req-set-0-val').fill('host-default');
    await hostHeadersCard.getByRole('button', { name: 'Add request header' }).click();
    await page.locator('#f-host-hdr-req-set-1-name').fill('X-Host-Keep');
    await page.locator('#f-host-hdr-req-set-1-val').fill('always-present');
    await hostHeadersCard.getByLabel('Remove request headers').fill('X-Client-Drop');
    await hostHeadersCard.getByLabel('Remove request headers').press('Enter');

    await hostHeadersCard.getByRole('button', { name: 'Add response header' }).click();
    await page.locator('#f-host-hdr-res-set-0-name').fill('X-Resp-Scope');
    await page.locator('#f-host-hdr-res-set-0-val').fill('host-resp');
    await hostHeadersCard.getByRole('button', { name: 'Add response header' }).click();
    await page.locator('#f-host-hdr-res-set-1-name').fill('X-Resp-Remove-On-Path');
    await page.locator('#f-host-hdr-res-set-1-val').fill('present-on-host');
    await hostHeadersCard.getByRole('button', { name: 'Add response header' }).click();
    await page.locator('#f-host-hdr-res-set-2-name').fill('X-Resp-Keep');
    await page.locator('#f-host-hdr-res-set-2-val').fill('shared-value');
    await hostHeadersCard.getByLabel('Remove response headers').fill('Server');
    await hostHeadersCard.getByLabel('Remove response headers').press('Enter');

    await openEditorSection(page, 'Certificate');
    await setEditorSwitch(page, 'Redirect HTTP to HTTPS', false);

    hostId = await saveHostEditor(page);
    expect(hostId).toBeGreaterThan(0);

    await waitForRoute(DOMAIN);
    await waitForBody(DOMAIN, 'X-Scope: host-default', '/base');
  });

  test('applies host-level request and response headers on catch-all route', async () => {
    const res = await httpGet(DOMAIN, '/base/hello', {
      'X-Client-Drop': 'should-be-stripped',
      'X-Client-Drop-Path': 'should-stay-on-host',
    });
    expect(res.status).toBe(200);
    expect(res.body).toContain('GET /base/hello HTTP');
    expect(res.body).toContain('X-Scope: host-default');
    expect(res.body).toContain('X-Host-Keep: always-present');
    expect(res.body).not.toContain('X-Client-Drop: should-be-stripped');
    expect(res.body).toContain('X-Client-Drop-Path: should-stay-on-host');

    expect(res.headers['x-resp-scope']).toBe('host-resp');
    expect(res.headers['x-resp-remove-on-path']).toBe('present-on-host');
    expect(res.headers['x-resp-keep']).toBe('shared-value');
    expect(res.headers['server']).toBeUndefined();
  });

  test('inherits host upstream, strips prefix, and overrides host headers on /v1/*', async () => {
    const res = await httpGet(DOMAIN, '/v1/orders/42?expand=1', {
      'X-Client-Drop': 'stripped-from-host-rule',
      'X-Client-Drop-Path': 'stripped-from-path-rule',
    });
    expect(res.status).toBe(200);
    expect(res.body).toContain('GET /orders/42?expand=1 HTTP');
    expect(res.body).not.toContain('GET /v1/orders/42');
    // Merged request headers: path overrides X-Scope, inherits X-Host-Keep & X-Client-Drop removal, adds X-Client-Drop-Path removal
    expect(res.body).toContain('X-Scope: path-v1');
    expect(res.body).not.toContain('X-Scope: host-default');
    expect(res.body).toContain('X-Host-Keep: always-present');
    expect(res.body).not.toContain('X-Client-Drop: stripped-from-host-rule');
    expect(res.body).not.toContain('X-Client-Drop-Path: stripped-from-path-rule');

    // Merged response headers: path wins over host despite Caddy deferred ResponseWriter ordering
    expect(res.headers['x-resp-scope']).toBe('override-v1');
    expect(res.headers['x-resp-remove-on-path']).toBeUndefined();
    expect(res.headers['x-resp-keep']).toBe('shared-value');
    expect(res.headers['server']).toBeUndefined();
  });

  test('routes custom upstream path rule with prefix strip and merged response headers', async () => {
    const res = await httpGet(DOMAIN, '/echo/ping');
    expect(res.status).toBe(200);
    expect(res.body.trim()).toBe('echo-server-2');
    expect(res.headers['x-custom-backend']).toBe('echo-2');
    expect(res.headers['x-resp-scope']).toBe('host-resp');
    expect(res.headers['server']).toBeUndefined();
  });

  test('persists extended path rules and host headers in editor UI after reload', async ({ page }) => {
    await openHostEditor(page, hostId!, 'Routing');
    await expect(page.getByText('Host upstreams · strips /v1 · 4 header rules')).toBeVisible();
    await expect(page.getByText('1 upstream · random, no health checks · strips /echo · 1 header rule')).toBeVisible();

    await openEditorSection(page, 'Headers');
    await expect(page.locator('#f-host-hdr-req-set-0-name')).toHaveValue('X-Scope');
    await expect(page.locator('#f-host-hdr-req-set-0-val')).toHaveValue('host-default');
    await expect(page.locator('#f-host-hdr-res-set-0-name')).toHaveValue('X-Resp-Scope');
    await expect(page.locator('#f-host-hdr-res-set-0-val')).toHaveValue('host-resp');
  });

  test('validates invalid stripPrefix and secrets in response headers via API', async ({ page }) => {
    const badStrip = await page.request.put(`${API_ORIGIN}/api/v1/proxy-hosts/${hostId}`, {
      headers: { Origin: API_ORIGIN },
      data: {
        locationRules: [{ path: '/v1/*', inheritUpstreams: true, stripPrefix: 'no-slash' }],
      },
    });
    expect(badStrip.status()).toBe(400);

    const badRespSecret = await page.request.put(`${API_ORIGIN}/api/v1/proxy-hosts/${hostId}`, {
      headers: { Origin: API_ORIGIN },
      data: {
        headers: { response: { set: { 'X-Leak': '{{secret.SOMETHING}}' } } },
      },
    });
    expect(badRespSecret.status()).toBe(400);

    const missingUpstream = await page.request.put(`${API_ORIGIN}/api/v1/proxy-hosts/${hostId}`, {
      headers: { Origin: API_ORIGIN },
      data: {
        locationRules: [{ path: '/bad/*', inheritUpstreams: false, upstreams: [] }],
      },
    });
    expect(missingUpstream.status()).toBe(400);
  });
});
