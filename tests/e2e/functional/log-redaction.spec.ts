/**
 * Functional E2E tests for issue #435:
 *  - Configurable header and query-parameter redaction in /analytics/settings
 *  - Real on-disk redaction in /logs/access.log (while upstream still receives real values)
 *  - Real on-disk redaction and mode (no world bits: 0640/0660) in /logs/waf-audit.log
 *  - Response headers omitted from /logs/waf-audit.log (SecAuditLogParts ABHZ)
 *  - Top-level uri query redaction in /logs/waf-rules.log
 *  - Explicit empty-list opt-out still redacts built-in credential and payment headers
 *
 * Domain: func-log-redact.test
 */
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { test, expect, request as playwrightRequest, type APIRequestContext } from '@playwright/test';
import { resolve } from 'node:path';
import { httpGet, waitForRoute } from '../../helpers/http';
import { caddyAdminGet } from '../../helpers/live-caddy';

const BASE_URL = 'http://localhost:3000';
const API = `${BASE_URL}/api/v1`;
const HEADERS = { 'Content-Type': 'application/json', Origin: BASE_URL };
const DOMAIN = 'func-log-redact.test';
const UPSTREAM = 'whoami-server:80';

let api: APIRequestContext;
let originalLogging: Record<string, unknown> | null = null;
let hostId: number | null = null;

function grepLogLines(file: string, marker: string): string[] {
  try {
    const out = execFileSync('docker', ['exec', 'ingressi-caddy', 'grep', '-F', marker, file], {
      encoding: 'utf-8',
      timeout: 10_000,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    return out.split('\n').filter(Boolean);
  } catch {
    return [];
  }
}

async function waitForLogLine(file: string, marker: string, timeoutMs = 20_000): Promise<string[]> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const lines = grepLogLines(file, marker);
    if (lines.length > 0) return lines;
    if (Date.now() > deadline) {
      throw new Error(`Timed out waiting for marker ${marker} in ${file}`);
    }
    await new Promise((r) => setTimeout(r, 400));
  }
}

async function waitForAdminConfig(path: string, check: (data: unknown) => boolean, timeoutMs = 20_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let last: unknown;
  for (;;) {
    try {
      const raw = caddyAdminGet(path);
      last = JSON.parse(raw);
      if (check(last)) return;
    } catch {
      // retry while Caddy reloads
    }
    if (Date.now() > deadline) {
      throw new Error(`Timed out waiting for Caddy admin config at ${path}; last=${JSON.stringify(last)}`);
    }
    await new Promise((r) => setTimeout(r, 400));
  }
}

test.describe.serial('Log redaction and WAF audit log hardening', () => {
  test.beforeAll(async () => {
    api = await playwrightRequest.newContext({
      baseURL: BASE_URL,
      storageState: resolve(__dirname, '../../.auth/admin.json'),
    });
    const res = await api.get(`${API}/settings/logging`);
    expect(res.ok(), await res.text()).toBe(true);
    const body = (await res.json()) as Record<string, unknown> | null;
    originalLogging = body && Object.keys(body).length > 0 ? body : { enabled: false, format: 'json' };
  });

  test.afterAll(async () => {
    try {
      if (originalLogging) {
        await api.put(`${API}/settings/logging`, { headers: HEADERS, data: originalLogging });
      }
      if (hostId !== null) {
        await api.delete(`${API}/proxy-hosts/${hostId}`, { headers: HEADERS });
      }
    } finally {
      await api?.dispose();
    }
  });

  test('setup: create WAF-enabled proxy host', async () => {
    test.setTimeout(90_000);
    const res = await api.post(`${API}/proxy-hosts`, {
      headers: HEADERS,
      data: {
        name: 'Functional Log Redaction',
        domains: [DOMAIN],
        upstreams: [UPSTREAM],
        sslForced: false,
        enabled: true,
        waf: {
          enabled: true,
          mode: 'On',
          load_owasp_crs: true,
          waf_mode: 'override',
        },
      },
    });
    expect(res.ok(), await res.text()).toBe(true);
    const created = (await res.json()) as { id: number };
    hostId = created.id;
    await waitForRoute(DOMAIN);
  });

  test('configure redaction lists via UI and verify live Caddy config', async ({ page }) => {
    test.setTimeout(60_000);
    await page.goto('/analytics/settings#logging');
    await page.waitForLoadState('networkidle');
    const main = page.getByRole('main');
    const card = main.locator('#logging');

    const logSwitch = card.getByRole('switch', { name: 'Log every proxied request' });
    if (!(await logSwitch.isChecked())) await logSwitch.click();
    await card.getByRole('group', { name: 'Log format' }).getByRole('button', { name: 'JSON' }).click();

    await card.locator('#settings-log-redacted-headers').fill(
      'Private-Token\nX-Api-Key\nx-e2e-custom-secret\n'
    );
    await card.locator('#settings-log-redacted-query-params').fill(
      'token\napi_key\ne2e_secret\n'
    );

    const saveBar = main.getByTestId('settings-save-bar');
    await saveBar.getByRole('button', { name: 'Save changes' }).click();
    await expect(saveBar.getByText('Logging settings saved and applied successfully')).toBeVisible({ timeout: 20_000 });

    const stored = (await (await api.get(`${API}/settings/logging`)).json()) as {
      enabled: boolean;
      format: string;
      redacted_headers: string[];
      redacted_query_params: string[];
    };
    expect(stored.enabled).toBe(true);
    expect(stored.format).toBe('json');
    expect(stored.redacted_headers).toEqual(['Private-Token', 'X-Api-Key', 'X-E2e-Custom-Secret']);
    expect(stored.redacted_query_params).toEqual(['token', 'api_key', 'e2e_secret']);

    await waitForAdminConfig('/config/apps/waf_audit_redaction', (data) => {
      const cfg = data as { headers?: string[]; query_params?: string[] } | null;
      return Boolean(
        cfg?.headers?.includes('X-E2e-Custom-Secret') &&
        cfg?.query_params?.includes('e2e_secret')
      );
    });
  });

  test('redacts access.log on disk while preserving real upstream headers and query params', async () => {
    const marker = `e2e-clean-${randomUUID().slice(0, 8)}`;
    const res = await httpGet(
      DOMAIN,
      `/${marker}?token=accTok1&e2e_secret=accSec2&safe=keep`,
      {
        Authorization: 'Bearer accJwt',
        Cookie: 'sid=accCookie',
        'Private-Token': 'accPt',
        'X-Api-Key': 'accAk',
        'X-E2E-Custom-Secret': 'accCustom',
        'Payment-Signature': 'accPaySig',
      }
    );
    expect(res.status).toBe(200);
    // Upstream must still receive real headers and query string.
    expect(res.body).toContain('X-E2e-Custom-Secret: accCustom');
    expect(res.body).toContain('Private-Token: accPt');
    expect(res.body).toContain('token=accTok1');
    expect(res.body).toContain('e2e_secret=accSec2');

    const lines = await waitForLogLine('/logs/access.log', marker);
    const raw = lines[lines.length - 1];
    for (const secret of ['accJwt', 'accCookie', 'accPt', 'accAk', 'accCustom', 'accPaySig', 'accTok1', 'accSec2']) {
      expect(raw, `access.log leaked ${secret}`).not.toContain(secret);
    }

    const entry = JSON.parse(raw) as {
      request: { uri: string; headers: Record<string, unknown> };
    };
    expect(entry.request.headers['Private-Token']).toBe('REDACTED');
    expect(entry.request.headers['X-Api-Key']).toBe('REDACTED');
    expect(entry.request.headers['X-E2e-Custom-Secret']).toBe('REDACTED');
    expect(entry.request.headers['Payment-Signature']).toBeUndefined();
    expect(entry.request.uri).toContain('token=REDACTED');
    expect(entry.request.uri).toContain('e2e_secret=REDACTED');
    expect(entry.request.uri).toContain('safe=keep');
  });

  test('redacts waf-audit.log and waf-rules.log on disk and enforces no world permissions', async () => {
    const marker = `e2e-waf-${randomUUID().slice(0, 8)}`;
    const res = await httpGet(
      DOMAIN,
      `/${marker}?token=wafTok1&e2e_secret=wafSec2&q=%3Cscript%3Ealert(1)%3C%2Fscript%3E`,
      {
        Authorization: 'Bearer wafJwt',
        Cookie: 'sid=wafCookie',
        'Private-Token': 'wafPt',
        'X-E2E-Custom-Secret': 'wafCustom',
      }
    );
    expect(res.status).toBe(403);

    const modeStr = execFileSync('docker', ['exec', 'ingressi-caddy', 'stat', '-c', '%a', '/logs/waf-audit.log'], {
      encoding: 'utf-8',
      timeout: 10_000,
    }).trim();
    const mode = parseInt(modeStr, 8);
    expect(mode & 0o007, `expected no world permissions on /logs/waf-audit.log, got ${modeStr}`).toBe(0);

    const auditLines = await waitForLogLine('/logs/waf-audit.log', marker);
    const rawAudit = auditLines[auditLines.length - 1];
    for (const secret of ['wafJwt', 'wafCookie', 'wafPt', 'wafCustom', 'wafTok1', 'wafSec2']) {
      expect(rawAudit, `waf-audit.log leaked ${secret}`).not.toContain(secret);
    }

    const audit = JSON.parse(rawAudit) as {
      transaction: {
        request: { uri: string; headers: Record<string, string[]> };
        response?: { headers?: Record<string, string[]> };
      };
      messages?: unknown[];
    };
    expect(audit.transaction.request.headers.host).toEqual([DOMAIN]);
    expect(audit.transaction.request.headers.authorization).toEqual(['REDACTED']);
    expect(audit.transaction.request.headers.cookie).toEqual(['REDACTED']);
    expect(audit.transaction.request.headers['private-token']).toEqual(['REDACTED']);
    expect(audit.transaction.request.headers['x-e2e-custom-secret']).toEqual(['REDACTED']);
    expect(audit.transaction.request.uri).toContain('token=REDACTED');
    expect(audit.transaction.request.uri).toContain('e2e_secret=REDACTED');
    expect(audit.transaction.response?.headers).toBeUndefined();
    expect((audit.messages ?? []).length).toBeGreaterThan(0);

    const ruleLines = await waitForLogLine('/logs/waf-rules.log', marker);
    const violationLine = ruleLines.find((l) => l.includes('WAF rule violation detected'));
    expect(violationLine, 'expected WAF rule violation detected line in waf-rules.log').toBeTruthy();
    const violation = JSON.parse(violationLine!) as { uri?: string };
    expect(violation.uri).toContain('token=REDACTED');
    expect(violation.uri).toContain('e2e_secret=REDACTED');
    for (const line of ruleLines) {
      for (const secret of ['wafJwt', 'wafCookie', 'wafPt', 'wafCustom', 'wafTok1', 'wafSec2']) {
        expect(line, `waf-rules.log leaked ${secret}`).not.toContain(secret);
      }
    }

    // Attack payload directly inside a credential cookie/header so CRS matches on the credential variable itself.
    const hdrMarker = `e2e-hdratk-${randomUUID().slice(0, 8)}`;
    const hdrRes = await httpGet(DOMAIN, `/${hdrMarker}`, {
      Cookie: 'sid=<script>alert(1)</script>wafCookieAtk',
      'X-E2E-Custom-Secret': '<script>alert(1)</script>wafHdrAtk',
    });
    expect(hdrRes.status).toBe(403);

    const hdrAuditLines = await waitForLogLine('/logs/waf-audit.log', hdrMarker);
    for (const line of hdrAuditLines) {
      expect(line, 'waf-audit.log leaked cookie attack payload').not.toContain('wafCookieAtk');
      expect(line, 'waf-audit.log leaked header attack payload').not.toContain('wafHdrAtk');
    }

    const hdrRuleLines = await waitForLogLine('/logs/waf-rules.log', hdrMarker);
    for (const line of hdrRuleLines) {
      expect(line, 'waf-rules.log leaked cookie attack payload').not.toContain('wafCookieAtk');
      expect(line, 'waf-rules.log leaked header attack payload').not.toContain('wafHdrAtk');
    }
  });

  test('explicit empty redaction arrays still redact built-in credential headers', async () => {
    const put = await api.put(`${API}/settings/logging`, {
      headers: HEADERS,
      data: {
        enabled: true,
        format: 'json',
        redacted_headers: [],
        redacted_query_params: [],
      },
    });
    expect(put.status(), await put.text()).toBe(200);

    await waitForAdminConfig('/config/apps/waf_audit_redaction', (data) => {
      const cfg = data as { headers?: string[]; query_params?: string[] } | null;
      return Boolean(cfg && (!cfg.headers || cfg.headers.length === 0) && (!cfg.query_params || cfg.query_params.length === 0));
    });

    const marker = `e2e-optout-${randomUUID().slice(0, 8)}`;
    const res = await httpGet(
      DOMAIN,
      `/${marker}?e2e_secret=optQuery&q=%3Cscript%3Ealert(1)%3C%2Fscript%3E`,
      {
        Authorization: 'Bearer optJwt',
        Cookie: 'sid=optCookie',
        'X-E2E-Custom-Secret': 'optCustom',
      }
    );
    expect(res.status).toBe(403);

    const accessLines = await waitForLogLine('/logs/access.log', marker);
    const rawAccess = accessLines[accessLines.length - 1];
    expect(rawAccess).not.toContain('optJwt');
    expect(rawAccess).not.toContain('optCookie');
    expect(rawAccess).toContain('optCustom');
    expect(rawAccess).toContain('optQuery');

    const auditLines = await waitForLogLine('/logs/waf-audit.log', marker);
    const rawAudit = auditLines[auditLines.length - 1];
    expect(rawAudit).not.toContain('optJwt');
    expect(rawAudit).not.toContain('optCookie');
    expect(rawAudit).toContain('optCustom');
    expect(rawAudit).toContain('optQuery');
  });
});
