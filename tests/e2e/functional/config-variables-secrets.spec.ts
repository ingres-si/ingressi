/**
 * Functional + Security E2E tests for Issue #429:
 * - Variables and Secrets store at /settings/variables and /api/v1/variables
 * - Secret values are encrypted at rest and never exposed in API or UI
 * - Safe JSON-leaf interpolation for values containing quotes and backslashes
 * - Interpolation in BOTH Raw Caddy JSON and host/path request headers
 * - Rotating a secret immediately updates live Caddy traffic
 * - Delete/rename protection (409) while referenced by a proxy host
 * - Validation: unknown variables (400), secrets in response headers (400)
 * - RBAC: non-admin custom role (settings:write + proxy_hosts:write) cannot
 *   create/edit/delete secrets, reference {{secret.*}} in headers, or add a
 *   destination to a host whose headers reference a secret
 *
 * Domain: func-vars-secrets.test
 */
import { test, expect } from '@playwright/test';
import { ensureLocalUser } from '../../helpers/e2e-sql';
import { httpGet, waitForBody, waitForRoute } from '../../helpers/http';

const API_ORIGIN = 'http://localhost:3000';
const DOMAIN = 'func-vars-secrets.test';
const VAR_NAME = 'E2E_APP_ENV';
const SECRET_NAME = 'E2E_API_TOKEN';
const SECRET_V1 = 'sec"v1\\alpha-9876';
const SECRET_V2 = 'sec"v2\\beta-4321';
const NON_ADMIN_USER = 'varseditor';
const NON_ADMIN_PASS = 'VarsEditor2026!';

test.describe.serial('Issue #429: Variables and Secrets Store', () => {
  let varId: number | null = null;
  let secretId: number | null = null;
  let hostId: number | null = null;
  let roleId: number | null = null;

  test.afterAll(async ({ browser }) => {
    const context = await browser.newContext();
    const page = await context.newPage();
    const headers = { Origin: API_ORIGIN };
    try {
      if (hostId) await page.request.delete(`${API_ORIGIN}/api/v1/proxy-hosts/${hostId}`, { headers });
      if (secretId) await page.request.delete(`${API_ORIGIN}/api/v1/variables/${secretId}`, { headers });
      if (varId) await page.request.delete(`${API_ORIGIN}/api/v1/variables/${varId}`, { headers });
      if (roleId) {
        // Delete user via API first if present
        const usersResp = await page.request.get(`${API_ORIGIN}/api/v1/users`);
        if (usersResp.ok()) {
          const users = (await usersResp.json()) as Array<{ id: number; username?: string; email?: string }>;
          const target = users.find((u) => u.username === NON_ADMIN_USER || u.email?.startsWith(`${NON_ADMIN_USER}@`));
          if (target) await page.request.delete(`${API_ORIGIN}/api/v1/users/${target.id}`, { headers });
        }
        await page.request.delete(`${API_ORIGIN}/api/v1/roles/${roleId}`, { headers });
      }
    } finally {
      await context.close();
    }
  });

  test('creates plain variable and secret via /settings/variables UI and never exposes secret value', async ({ page }) => {
    await page.goto('/settings/variables');
    await expect(page.getByRole('heading', { level: 1, name: 'Variables and secrets' })).toBeVisible();

    // Create plain variable
    await page.getByRole('button', { name: 'Add variable' }).click();
    await page.getByLabel('Name', { exact: true }).fill(VAR_NAME);
    await page.getByLabel('Value', { exact: true }).fill('staging-e2e');
    await page.getByLabel('Description (optional)').fill('Environment tag');
    await page.getByRole('button', { name: 'Create', exact: true }).click();
    await expect(page.getByRole('dialog')).toHaveCount(0);
    await expect(page.locator('#variables-list').getByText(`{{var.${VAR_NAME}}}`)).toBeVisible();
    await expect(page.locator('#variables-list').getByText('staging-e2e')).toBeVisible();

    // Create encrypted secret with JSON-hostile characters (quote + backslash)
    await page.getByRole('button', { name: 'Add variable' }).click();
    await page.getByLabel('Name', { exact: true }).fill(SECRET_NAME);
    await page.getByRole('switch', { name: 'Encrypt as secret' }).click();
    await page.getByLabel('Value', { exact: true }).fill(SECRET_V1);
    await page.getByLabel('Description (optional)').fill('Upstream API token');
    await page.getByRole('button', { name: 'Create', exact: true }).click();
    await expect(page.getByRole('dialog')).toHaveCount(0);
    await expect(page.locator('#variables-list').getByText(`{{secret.${SECRET_NAME}}}`)).toBeVisible();

    // Secret plaintext must NEVER appear in DOM
    const bodyText = await page.locator('body').innerText();
    expect(bodyText).not.toContain(SECRET_V1);

    // Fetch via API and verify redaction
    const listResp = await page.request.get(`${API_ORIGIN}/api/v1/variables`);
    expect(listResp.ok()).toBeTruthy();
    const list = (await listResp.json()) as Array<{ id: number; name: string; isSecret: boolean; value: string | null; hasValue: boolean }>;
    const listText = JSON.stringify(list);
    expect(listText).not.toContain(SECRET_V1);

    const varRow = list.find((entry) => entry.name === VAR_NAME)!;
    const secretRow = list.find((entry) => entry.name === SECRET_NAME)!;
    expect(varRow.value).toBe('staging-e2e');
    expect(secretRow.isSecret).toBe(true);
    expect(secretRow.value).toBeNull();
    expect(secretRow.hasValue).toBe(true);

    varId = varRow.id;
    secretId = secretRow.id;

    const getResp = await page.request.get(`${API_ORIGIN}/api/v1/variables/${secretId}`);
    expect(getResp.ok()).toBeTruthy();
    expect(await getResp.text()).not.toContain(SECRET_V1);
  });

  test('rejects unknown variables and secrets in response headers', async ({ page }) => {
    const headers = { Origin: API_ORIGIN };

    const unknownResp = await page.request.post(`${API_ORIGIN}/api/v1/proxy-hosts`, {
      headers,
      data: {
        name: 'Bad Var Host',
        domains: ['bad-var.test'],
        upstreams: ['whoami-server:80'],
        headers: { request: { set: { 'X-Env': '{{var.DOES_NOT_EXIST}}' } } },
      },
    });
    expect(unknownResp.status()).toBe(400);

    const wrongKindResp = await page.request.post(`${API_ORIGIN}/api/v1/proxy-hosts`, {
      headers,
      data: {
        name: 'Wrong Kind Host',
        domains: ['wrong-kind.test'],
        upstreams: ['whoami-server:80'],
        headers: { request: { set: { 'X-Tok': `{{var.${SECRET_NAME}}}` } } },
      },
    });
    expect(wrongKindResp.status()).toBe(400);

    const leakResp = await page.request.post(`${API_ORIGIN}/api/v1/proxy-hosts`, {
      headers,
      data: {
        name: 'Leak Host',
        domains: ['leak.test'],
        upstreams: ['whoami-server:80'],
        headers: { response: { set: { 'X-Leak': `{{secret.${SECRET_NAME}}}` } } },
      },
    });
    expect(leakResp.status()).toBe(400);
  });

  test('resolves variables and JSON-special secrets in BOTH request headers and raw Caddy JSON', async ({ page }) => {
    const createResp = await page.request.post(`${API_ORIGIN}/api/v1/proxy-hosts`, {
      headers: { Origin: API_ORIGIN },
      data: {
        name: 'Issue 429 Live Host',
        domains: [DOMAIN],
        upstreams: ['whoami-server:80'],
        sslForced: false,
        headers: {
          request: {
            set: {
              'X-Header-Env': `{{var.${VAR_NAME}}}`,
              'X-Header-Secret': `{{secret.${SECRET_NAME}}}`,
            },
          },
          response: {
            set: {
              'X-Resp-Env': `{{var.${VAR_NAME}}}`,
            },
          },
        },
        customReverseProxyJson: JSON.stringify({
          headers: {
            request: {
              set: {
                'X-Json-Secret': [`raw:{{secret.${SECRET_NAME}}}`],
                'X-Json-Env': [`raw:{{var.${VAR_NAME}}}`],
              },
            },
          },
        }),
        customPreHandlersJson: JSON.stringify([
          {
            handler: 'headers',
            request: {
              set: {
                'X-Pre-Secret': [`pre:{{secret.${SECRET_NAME}}}`],
              },
            },
          },
        ]),
      },
    });
    expect(createResp.status()).toBe(201);
    hostId = (await createResp.json()).id;

    await waitForRoute(DOMAIN);
    await waitForBody(DOMAIN, `X-Header-Secret: ${SECRET_V1}`, '/check');

    const res = await httpGet(DOMAIN, '/check');
    expect(res.status).toBe(200);
    expect(res.body).toContain('X-Header-Env: staging-e2e');
    expect(res.body).toContain(`X-Header-Secret: ${SECRET_V1}`);
    expect(res.body).toContain(`X-Json-Secret: raw:${SECRET_V1}`);
    expect(res.body).toContain('X-Json-Env: raw:staging-e2e');
    expect(res.body).toContain(`X-Pre-Secret: pre:${SECRET_V1}`);
    expect(res.headers['x-resp-env']).toBe('staging-e2e');
  });

  test('blocks deletion while referenced in API and UI', async ({ page }) => {
    const delResp = await page.request.delete(`${API_ORIGIN}/api/v1/variables/${secretId}`, {
      headers: { Origin: API_ORIGIN },
    });
    expect(delResp.status()).toBe(409);

    await page.goto('/settings/variables');
    await expect(page.getByText('Used by 1 host').first()).toBeVisible();
    await page.getByRole('button', { name: `Delete ${SECRET_NAME}` }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Delete' }).click();
    await expect(page.getByRole('alert')).toContainText('referenced by "Issue 429 Live Host"');
    await page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click();
  });

  test('rotating a secret immediately updates live Caddy traffic', async ({ page }) => {
    await page.goto('/settings/variables');
    await page.getByRole('button', { name: `Edit ${SECRET_NAME}` }).click();
    await page.getByLabel('New secret value').fill(SECRET_V2);
    await page.getByRole('button', { name: 'Save changes' }).click();
    await expect(page.getByRole('dialog')).toHaveCount(0);

    await waitForBody(DOMAIN, `X-Header-Secret: ${SECRET_V2}`, '/rotated');
    const res = await httpGet(DOMAIN, '/rotated');
    expect(res.status).toBe(200);
    expect(res.body).toContain(`X-Header-Secret: ${SECRET_V2}`);
    expect(res.body).toContain(`X-Json-Secret: raw:${SECRET_V2}`);
    expect(res.body).toContain(`X-Pre-Secret: pre:${SECRET_V2}`);
  });

  test('enforces admin-only RBAC for secrets and hosts with secret headers', async ({ page, browser }) => {
    const headers = { Origin: API_ORIGIN };
    const roleResp = await page.request.post(`${API_ORIGIN}/api/v1/roles`, {
      headers,
      data: {
        name: 'E2E Vars Editor',
        permissions: ['settings:read', 'settings:write', 'proxy_hosts:read', 'proxy_hosts:write'],
      },
    });
    expect(roleResp.status()).toBe(201);
    roleId = (await roleResp.json()).id;

    ensureLocalUser({ username: NON_ADMIN_USER, password: NON_ADMIN_PASS, role: 'viewer' });
    const usersResp = await page.request.get(`${API_ORIGIN}/api/v1/users`);
    const users = (await usersResp.json()) as Array<{ id: number; username?: string; email?: string }>;
    const editorUser = users.find((u) => u.username === NON_ADMIN_USER || u.email?.startsWith(`${NON_ADMIN_USER}@`))!;
    const assignResp = await page.request.put(`${API_ORIGIN}/api/v1/users/${editorUser.id}`, {
      headers,
      data: { role: 'viewer', customRoleId: roleId },
    });
    expect(assignResp.ok()).toBeTruthy();

    const editorContext = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const editorPage = await editorContext.newPage();
    try {
      await editorPage.goto(`${API_ORIGIN}/login`);
      await editorPage.getByLabel('Username').fill(NON_ADMIN_USER);
      await editorPage.getByLabel('Password').fill(NON_ADMIN_PASS);
      await editorPage.getByRole('button', { name: 'Sign in', exact: true }).click();
      await editorPage.waitForURL((url) => !url.pathname.includes('/login'), { timeout: 60_000 });

      // Non-admin CAN create plain variables
      const plainResp = await editorPage.request.post(`${API_ORIGIN}/api/v1/variables`, {
        headers,
        data: { name: 'NON_ADMIN_VAR', isSecret: false, value: 'ok' },
      });
      expect(plainResp.status()).toBe(201);
      const plainId = (await plainResp.json()).id;

      // Non-admin CANNOT put Caddy host placeholders into a plain variable
      const hostPlaceholderResp = await editorPage.request.post(`${API_ORIGIN}/api/v1/variables`, {
        headers,
        data: { name: 'BAD_PLACEHOLDER', isSecret: false, value: '{env.SESSION_SECRET}' },
      });
      expect(hostPlaceholderResp.status()).toBe(403);

      // Non-admin CANNOT modify a plain variable referenced in an admin's Raw Caddy JSON
      const tamperJsonVarResp = await editorPage.request.put(`${API_ORIGIN}/api/v1/variables/${varId}`, {
        headers,
        data: { value: 'tampered-by-non-admin' },
      });
      expect(tamperJsonVarResp.status()).toBe(403);

      // Non-admin CANNOT create, update, or delete secrets
      const createSecretResp = await editorPage.request.post(`${API_ORIGIN}/api/v1/variables`, {
        headers,
        data: { name: 'BAD_SECRET', isSecret: true, value: 'nope' },
      });
      expect(createSecretResp.status()).toBe(403);

      const updateSecretResp = await editorPage.request.put(`${API_ORIGIN}/api/v1/variables/${secretId}`, {
        headers,
        data: { value: 'hijacked' },
      });
      expect(updateSecretResp.status()).toBe(403);

      const deleteSecretResp = await editorPage.request.delete(`${API_ORIGIN}/api/v1/variables/${secretId}`, {
        headers,
      });
      expect(deleteSecretResp.status()).toBe(403);

      // Non-admin CANNOT reference secrets in headers
      const refSecretResp = await editorPage.request.post(`${API_ORIGIN}/api/v1/proxy-hosts`, {
        headers,
        data: {
          name: 'Sneaky Host',
          domains: ['sneaky.test'],
          upstreams: ['whoami-server:80'],
          headers: { request: { set: { 'X-Steal': `{{secret.${SECRET_NAME}}}` } } },
        },
      });
      expect(refSecretResp.status()).toBe(403);

      // Non-admin CANNOT add an upstream to a host that carries secret headers
      const exfilResp = await editorPage.request.put(`${API_ORIGIN}/api/v1/proxy-hosts/${hostId}`, {
        headers,
        data: { upstreams: ['whoami-server:80', 'echo-server:8080'] },
      });
      expect(exfilResp.status()).toBe(403);

      // Clean up plain variable
      expect((await editorPage.request.delete(`${API_ORIGIN}/api/v1/variables/${plainId}`, { headers })).ok()).toBeTruthy();
    } finally {
      await editorContext.close();
    }
  });

  test('allows deletion once host references are removed', async ({ page }) => {
    const headers = { Origin: API_ORIGIN };
    const delHost = await page.request.delete(`${API_ORIGIN}/api/v1/proxy-hosts/${hostId}`, { headers });
    expect(delHost.ok()).toBeTruthy();
    hostId = null;

    const delSecret = await page.request.delete(`${API_ORIGIN}/api/v1/variables/${secretId}`, { headers });
    expect(delSecret.ok()).toBeTruthy();
    secretId = null;

    const delVar = await page.request.delete(`${API_ORIGIN}/api/v1/variables/${varId}`, { headers });
    expect(delVar.ok()).toBeTruthy();
    varId = null;
  });
});
