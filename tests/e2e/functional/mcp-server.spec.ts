/**
 * Functional + security E2E tests for the OAuth 2.1 MCP server:
 * - RFC 9728 & RFC 8414 discovery metadata through Next.js rewrites
 * - Unauthenticated 401 WWW-Authenticate resource_metadata challenge
 * - RFC 7591 dynamic client registration validation & creation
 * - Real browser login -> /oauth/authorize consent flow under live
 *   `form-action 'self'` CSP with zero console/page/CSP errors
 * - Exact redirect_uri match on token exchange (even for loopback ports)
 * - Live MCP tool calls (`initialize`, `tools/list`, `create_proxy_host`,
 *   `delete_proxy_host`) verified against live Caddy routing
 * - Assigning access through MCP: a group granted to a host lets a member in
 *   through the live sign-in portal, and removing the member refuses them
 * - Security checks: hostile Origin (403), query-string token (400),
 *   GET/DELETE 405, duplicate form params (400), step-up scope challenge
 *   (403 insufficient_scope), refresh rotation & reuse detection,
 *   authorization code replay family revocation
 * - /mcp dashboard UI: Connected apps Disconnect, disabling dynamic
 *   registration (hides registration_endpoint + 403), disabling MCP server (404)
 *
 * Domains: func-mcp-e2e.test, func-mcp-access.test
 */
import { test, expect } from '@playwright/test';
import { createHash, randomBytes } from 'node:crypto';
import { httpGet, waitForRoute, waitForStatus } from '../../helpers/http';

const API_ORIGIN = 'http://localhost:3000';
const MCP_URL = `${API_ORIGIN}/api/mcp`;
const DOMAIN = 'func-mcp-e2e.test';
const ACCESS_DOMAIN = 'func-mcp-access.test';
const REDIRECT_URI = 'http://127.0.0.1:43210/callback';
const CLIENT_NAME = 'E2E MCP Client';

function pkce(): { verifier: string; challenge: string } {
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

function mcpHeaders(token?: string, extra: Record<string, string> = {}): Record<string, string> {
  return {
    'Content-Type': 'application/json',
    Accept: 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...extra,
  };
}

test.describe.serial('OAuth 2.1 MCP server', () => {
  let clientId: string | null = null;
  let createdHostId: number | null = null;
  let createdGroupId: number | null = null;
  let createdExclusionId: number | null = null;
  let writeCode: string | null = null;
  let writeVerifier: string | null = null;
  let writeAccessToken: string | null = null;

  test.afterAll(async ({ browser }) => {
    const context = await browser.newContext();
    const headers = { Origin: API_ORIGIN, 'Content-Type': 'application/json' };
    try {
      await context.request.put(`${API_ORIGIN}/api/v1/mcp/settings`, {
        headers,
        data: { enabled: true, allowDynamicRegistration: true },
      });
      if (createdExclusionId !== null) {
        await context.request.delete(`${API_ORIGIN}/api/v1/waf/exclusions/${createdExclusionId}`, {
          headers: { Origin: API_ORIGIN },
        });
      }
      if (createdHostId !== null) {
        await context.request.delete(`${API_ORIGIN}/api/v1/proxy-hosts/${createdHostId}`, {
          headers: { Origin: API_ORIGIN },
        });
      }
      if (createdGroupId !== null) {
        await context.request.delete(`${API_ORIGIN}/api/v1/groups/${createdGroupId}`, {
          headers: { Origin: API_ORIGIN },
        });
      }
      if (clientId) {
        await context.request.delete(`${API_ORIGIN}/api/v1/mcp/clients/${clientId}`, {
          headers: { Origin: API_ORIGIN },
        });
      }
    } finally {
      await context.close();
    }
  });

  test('serves discovery metadata and challenges unauthenticated requests', async ({ request }) => {
    for (const path of [
      '/.well-known/oauth-protected-resource',
      '/.well-known/oauth-protected-resource/api/mcp',
    ]) {
      const res = await request.get(`${API_ORIGIN}${path}`);
      expect(res.status(), path).toBe(200);
      expect(await res.json()).toMatchObject({
        resource: MCP_URL,
        authorization_servers: [API_ORIGIN],
        bearer_methods_supported: ['header'],
      });
    }

    const asRes = await request.get(`${API_ORIGIN}/.well-known/oauth-authorization-server`);
    expect(asRes.status()).toBe(200);
    expect(await asRes.json()).toMatchObject({
      issuer: API_ORIGIN,
      authorization_endpoint: `${API_ORIGIN}/oauth/authorize`,
      token_endpoint: `${API_ORIGIN}/api/oauth/token`,
      registration_endpoint: `${API_ORIGIN}/api/oauth/register`,
      revocation_endpoint: `${API_ORIGIN}/api/oauth/revoke`,
      code_challenge_methods_supported: ['S256'],
      authorization_response_iss_parameter_supported: true,
    });

    const unauth = await request.post(MCP_URL, {
      headers: mcpHeaders(),
      data: { jsonrpc: '2.0', id: 1, method: 'tools/list' },
    });
    expect(unauth.status()).toBe(401);
    const challenge = unauth.headers()['www-authenticate'] ?? '';
    expect(challenge).toContain(`resource_metadata="${API_ORIGIN}/.well-known/oauth-protected-resource"`);
  });

  test('validates and registers a dynamic OAuth client', async ({ request }) => {
    const badRedirect = await request.post(`${API_ORIGIN}/api/oauth/register`, {
      headers: { 'Content-Type': 'application/json' },
      data: {
        client_name: 'Bad Redirect',
        redirect_uris: ['http://evil.example.com/callback'],
        token_endpoint_auth_method: 'none',
      },
    });
    expect(badRedirect.status()).toBe(400);
    expect(await badRedirect.json()).toMatchObject({ error: 'invalid_redirect_uri' });

    const badScope = await request.post(`${API_ORIGIN}/api/oauth/register`, {
      headers: { 'Content-Type': 'application/json' },
      data: {
        client_name: 'Bad Scope',
        redirect_uris: [REDIRECT_URI],
        token_endpoint_auth_method: 'none',
        scope: 'mcp.admin',
      },
    });
    expect(badScope.status()).toBe(400);
    expect(await badScope.json()).toMatchObject({ error: 'invalid_client_metadata' });

    const ok = await request.post(`${API_ORIGIN}/api/oauth/register`, {
      headers: { 'Content-Type': 'application/json' },
      data: {
        client_name: CLIENT_NAME,
        redirect_uris: [REDIRECT_URI],
        token_endpoint_auth_method: 'none',
      },
    });
    expect(ok.status()).toBe(201);
    const body = (await ok.json()) as { client_id: string };
    expect(body.client_id).toMatch(/^mcp_/);
    clientId = body.client_id;
  });

  test('completes browser login and OAuth consent under live CSP without errors', async ({ browser }) => {
    expect(clientId).toBeTruthy();
    const { verifier, challenge } = pkce();
    writeVerifier = verifier;

    const context = await browser.newContext({
      storageState: { cookies: [], origins: [] },
    });
    const browserErrors: string[] = [];
    const page = await context.newPage();
    page.on('pageerror', (err) => browserErrors.push(`pageerror: ${err.message}`));
    page.on('console', (msg) => {
      if (msg.type() === 'error') browserErrors.push(`console.error: ${msg.text()}`);
    });

    await context.route(`${REDIRECT_URI}*`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'text/html',
        body: '<!doctype html><html><body>Callback received</body></html>',
      });
    });

    try {
      const params = new URLSearchParams({
        client_id: clientId!,
        redirect_uri: REDIRECT_URI,
        response_type: 'code',
        code_challenge: challenge,
        code_challenge_method: 'S256',
        scope: 'mcp.write',
        resource: MCP_URL,
        state: 'e2e-state-1',
      });

      await page.goto(`${API_ORIGIN}/oauth/authorize?${params.toString()}`);
      await expect(page).toHaveURL(/\/login\?next=/);

      await page.getByRole('textbox', { name: /username/i }).fill('testadmin');
      await page.getByRole('textbox', { name: /password/i }).fill('TestPassword2026!');
      await page.getByRole('button', { name: /sign in/i }).click();

      await expect(page.getByRole('heading', { name: `Authorize ${CLIENT_NAME}?` })).toBeVisible({
        timeout: 20_000,
      });
      await expect(page.getByText(/runs on your own computer/i)).toBeVisible();

      await page.getByRole('button', { name: 'Authorize' }).click();
      await page.waitForURL((url) => url.origin === 'http://127.0.0.1:43210' && url.pathname === '/callback', {
        timeout: 20_000,
      });

      const callbackUrl = new URL(page.url());
      expect(callbackUrl.searchParams.get('state')).toBe('e2e-state-1');
      expect(callbackUrl.searchParams.get('iss')).toBe(API_ORIGIN);
      const code = callbackUrl.searchParams.get('code');
      expect(code).toMatch(/^mcp_ac_/);
      writeCode = code;

      expect(browserErrors).toEqual([]);
    } finally {
      await context.close();
    }
  });

  test('enforces exact redirect_uri, exchanges PKCE code, and routes live Caddy traffic via MCP tools', async ({ request }) => {
    expect(clientId).toBeTruthy();
    expect(writeCode).toBeTruthy();
    expect(writeVerifier).toBeTruthy();

    // Mismatched loopback port must be refused at token exchange.
    const wrongPort = await request.post(`${API_ORIGIN}/api/oauth/token`, {
      form: {
        grant_type: 'authorization_code',
        client_id: clientId!,
        code: writeCode!,
        redirect_uri: 'http://127.0.0.1:9999/callback',
        code_verifier: writeVerifier!,
        resource: MCP_URL,
      },
    });
    expect(wrongPort.status()).toBe(400);
    expect(await wrongPort.json()).toMatchObject({ error: 'invalid_grant' });

    const exchanged = await request.post(`${API_ORIGIN}/api/oauth/token`, {
      form: {
        grant_type: 'authorization_code',
        client_id: clientId!,
        code: writeCode!,
        redirect_uri: REDIRECT_URI,
        code_verifier: writeVerifier!,
        resource: MCP_URL,
      },
    });
    expect(exchanged.status()).toBe(200);
    const tokens = (await exchanged.json()) as { access_token: string; refresh_token: string; scope: string };
    expect(tokens.access_token).toMatch(/^mcp_at_/);
    expect(tokens.refresh_token).toMatch(/^mcp_rt_/);
    expect(tokens.scope).toBe('mcp.write');
    writeAccessToken = tokens.access_token;

    // Initialize
    const init = await request.post(MCP_URL, {
      headers: mcpHeaders(writeAccessToken),
      data: {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-11-25',
          capabilities: {},
          clientInfo: { name: CLIENT_NAME, version: '1.0.0' },
        },
      },
    });
    expect(init.status()).toBe(200);
    expect(await init.json()).toMatchObject({
      result: { protocolVersion: '2025-11-25', capabilities: { tools: {}, resources: {}, prompts: {} } },
    });

    // tools/list drift assertions
    const listRes = await request.post(MCP_URL, {
      headers: mcpHeaders(writeAccessToken),
      data: { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    });
    expect(listRes.status()).toBe(200);
    const listBody = (await listRes.json()) as {
      result: { tools: Array<{ name: string; description: string; inputSchema: { properties?: Record<string, unknown> } }> };
    };
    expect(listBody.result.tools).toHaveLength(52);
    const toolNames = listBody.result.tools.map((t) => t.name);
    expect(toolNames).toEqual(expect.arrayContaining(['get_settings', 'list_waf_hosts', 'create_waf_exclusion', 'get_blocked_sources', 'get_proxy_host_health', 'query_request_log']));
    const createTool = listBody.result.tools.find((t) => t.name === 'create_proxy_host');
    expect(createTool?.inputSchema.properties).not.toHaveProperty('allowWebsocket');
    const secTool = listBody.result.tools.find((t) => t.name === 'list_security_events');
    expect(secTool?.description).toContain('analytics:read');

    // Create a real proxy host and confirm Caddy serves it live.
    const createRes = await request.post(MCP_URL, {
      headers: mcpHeaders(writeAccessToken),
      data: {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'create_proxy_host',
          arguments: {
            name: 'E2E MCP Host',
            domains: [DOMAIN],
            upstreams: ['echo-server:8080'],
            sslForced: false,
          },
        },
      },
    });
    expect(createRes.status()).toBe(200);
    const createBody = (await createRes.json()) as {
      result: { isError?: boolean; structuredContent: { id: number } };
    };
    expect(createBody.result.isError).not.toBe(true);
    createdHostId = createBody.result.structuredContent.id;

    await waitForRoute(DOMAIN, 20_000);
    const served = await httpGet(DOMAIN);
    expect(served.status).toBe(200);

    // Exercise list text payload fix and new MCP tools against the live stack.
    const listHostsRes = await request.post(MCP_URL, {
      headers: mcpHeaders(writeAccessToken),
      data: { jsonrpc: '2.0', id: 30, method: 'tools/call', params: { name: 'list_proxy_hosts', arguments: { search: DOMAIN } } },
    });
    expect(listHostsRes.status()).toBe(200);
    const listHostsBody = (await listHostsRes.json()) as {
      result: { isError?: boolean; content: Array<{ text: string }>; structuredContent: { items: Array<{ id: number }> } };
    };
    expect(listHostsBody.result.isError).not.toBe(true);
    expect(listHostsBody.result.content[0].text).toContain(DOMAIN);
    expect(listHostsBody.result.structuredContent.items.some((h) => h.id === createdHostId)).toBe(true);

    const healthRes = await request.post(MCP_URL, {
      headers: mcpHeaders(writeAccessToken),
      data: { jsonrpc: '2.0', id: 31, method: 'tools/call', params: { name: 'get_proxy_host_health', arguments: { id: createdHostId } } },
    });
    expect(healthRes.status()).toBe(200);
    const healthBody = (await healthRes.json()) as { result: { isError?: boolean; structuredContent: { proxyHostId: number } } };
    expect(healthBody.result.isError).not.toBe(true);
    expect(healthBody.result.structuredContent.proxyHostId).toBe(createdHostId);

    const settingsRes = await request.post(MCP_URL, {
      headers: mcpHeaders(writeAccessToken),
      data: { jsonrpc: '2.0', id: 32, method: 'tools/call', params: { name: 'get_settings', arguments: {} } },
    });
    expect(settingsRes.status()).toBe(200);
    const settingsBody = (await settingsRes.json()) as { result: { isError?: boolean; content: Array<{ text: string }>; structuredContent: { groups: Record<string, unknown> } } };
    expect(settingsBody.result.isError).not.toBe(true);
    expect(settingsBody.result.structuredContent.groups).toHaveProperty('cloudflare');
    expect(settingsBody.result.structuredContent.groups.cloudflare).not.toHaveProperty('apiToken');

    const badSettingsWrite = await request.post(MCP_URL, {
      headers: mcpHeaders(writeAccessToken),
      data: {
        jsonrpc: '2.0',
        id: 33,
        method: 'tools/call',
        params: { name: 'update_settings', arguments: { group: 'cloudflare', value: { apiToken: 'blocked' } } },
      },
    });
    expect(badSettingsWrite.status()).toBe(200);
    expect((await badSettingsWrite.json()) as { error?: { code: number } }).toMatchObject({ error: { code: -32602 } });

    const wafHostsRes = await request.post(MCP_URL, {
      headers: mcpHeaders(writeAccessToken),
      data: { jsonrpc: '2.0', id: 34, method: 'tools/call', params: { name: 'list_waf_hosts', arguments: { search: DOMAIN } } },
    });
    expect(wafHostsRes.status()).toBe(200);
    expect(((await wafHostsRes.json()) as { result: { isError?: boolean } }).result.isError).not.toBe(true);

    const createExclRes = await request.post(MCP_URL, {
      headers: mcpHeaders(writeAccessToken),
      data: {
        jsonrpc: '2.0',
        id: 35,
        method: 'tools/call',
        params: {
          name: 'create_waf_exclusion',
          arguments: { ruleId: 930120, proxyHostId: createdHostId, path: '/e2e-report', pathMatch: 'exact', reason: 'E2E test exclusion' },
        },
      },
    });
    expect(createExclRes.status()).toBe(200);
    const createExclBody = (await createExclRes.json()) as { result: { isError?: boolean; structuredContent: { id: number } } };
    expect(createExclBody.result.isError).not.toBe(true);
    createdExclusionId = createExclBody.result.structuredContent.id;

    const listExclRes = await request.post(MCP_URL, {
      headers: mcpHeaders(writeAccessToken),
      data: { jsonrpc: '2.0', id: 36, method: 'tools/call', params: { name: 'list_waf_exclusions', arguments: { scope: 'host', proxyHostId: createdHostId } } },
    });
    expect(listExclRes.status()).toBe(200);
    const listExclBody = (await listExclRes.json()) as { result: { structuredContent: { items: Array<{ id: number }> } } };
    expect(listExclBody.result.structuredContent.items.some((e) => e.id === createdExclusionId)).toBe(true);

    const delExclRes = await request.post(MCP_URL, {
      headers: mcpHeaders(writeAccessToken),
      data: { jsonrpc: '2.0', id: 37, method: 'tools/call', params: { name: 'delete_waf_exclusion', arguments: { id: createdExclusionId } } },
    });
    expect(delExclRes.status()).toBe(200);
    expect(((await delExclRes.json()) as { result: { isError?: boolean } }).result.isError).not.toBe(true);
    createdExclusionId = null;

    const blockedSourcesRes = await request.post(MCP_URL, {
      headers: mcpHeaders(writeAccessToken),
      data: { jsonrpc: '2.0', id: 38, method: 'tools/call', params: { name: 'get_blocked_sources', arguments: {} } },
    });
    expect(blockedSourcesRes.status()).toBe(200);
    expect(((await blockedSourcesRes.json()) as { result: { isError?: boolean } }).result.isError).not.toBe(true);

    // Delete the proxy host via MCP.
    const deleteRes = await request.post(MCP_URL, {
      headers: mcpHeaders(writeAccessToken),
      data: {
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: { name: 'delete_proxy_host', arguments: { id: createdHostId } },
      },
    });
    expect(deleteRes.status()).toBe(200);
    const deleteBody = (await deleteRes.json()) as { result: { isError?: boolean; structuredContent: { deleted: boolean } } };
    expect(deleteBody.result.isError).not.toBe(true);
    expect(deleteBody.result.structuredContent.deleted).toBe(true);
    createdHostId = null;
  });

  test('assigns host access through a group, and takes it away, on live traffic', async ({ browser, request }) => {
    expect(writeAccessToken).toBeTruthy();
    const callTool = async (name: string, args: Record<string, unknown>) => {
      const res = await request.post(MCP_URL, {
        headers: mcpHeaders(writeAccessToken!),
        data: { jsonrpc: '2.0', id: 20, method: 'tools/call', params: { name, arguments: args } },
      });
      expect(res.status(), name).toBe(200);
      const { result } = (await res.json()) as { result: { isError?: boolean; structuredContent: Record<string, unknown> } };
      expect(result.isError, `${name}: ${JSON.stringify(result)}`).not.toBe(true);
      return result.structuredContent;
    };

    const users = (await callTool('list_users', { search: 'testadmin' })).items as Array<{ id: number }>;
    const userId = users[0].id;
    const host = await callTool('create_proxy_host', {
      name: 'E2E MCP Access Host',
      domains: [ACCESS_DOMAIN],
      upstreams: ['echo-server:8080'],
      sslForced: false,
      ingressiForwardAuth: { enabled: true },
    });
    createdHostId = host.id as number;
    createdGroupId = (await callTool('create_group', { name: 'E2E MCP Group' })).id as number;
    await callTool('add_group_member', { groupId: createdGroupId, userId });
    expect(await callTool('set_proxy_host_access', { id: createdHostId, groupIds: [createdGroupId] })).toMatchObject({
      forwardAuthEnabled: true,
      userIds: [],
      groupIds: [createdGroupId],
    });
    await waitForStatus(ACCESS_DOMAIN, 302, 20_000);

    // The member signs in at the portal and reaches the upstream.
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    let cookie: string;
    try {
      const page = await context.newPage();
      await page.goto(`${API_ORIGIN}/portal?rd=http://${ACCESS_DOMAIN}/`);
      // Read the answer before the page follows it: the test domain does not resolve.
      let redirectTo: string | null = null;
      await page.route('**/api/forward-auth/login', async (route) => {
        const response = await route.fetch();
        redirectTo = ((await response.json()) as { redirectTo?: string }).redirectTo ?? null;
        await route.fulfill({ response });
      });
      await page.getByLabel('Username').fill('testadmin');
      await page.getByLabel('Password').fill('TestPassword2026!');
      await page.getByRole('button', { name: 'Sign in', exact: true }).click();
      await expect.poll(() => redirectTo, { timeout: 15_000 }).toContain('/.ingressi-auth/callback');
      const callback = new URL(redirectTo!);
      const signedIn = await httpGet(ACCESS_DOMAIN, callback.pathname + callback.search);
      cookie = String(signedIn.headers['set-cookie'] ?? '').match(/_ingressi_fa=[^;]+/)?.[0] ?? '';
      expect(cookie).toBeTruthy();
    } finally {
      await context.close();
    }
    expect((await httpGet(ACCESS_DOMAIN, '/', { Cookie: cookie })).status).toBe(200);

    // Out of the group, the same session goes back to the portal.
    await callTool('remove_group_member', { groupId: createdGroupId, userId });
    const refused = await httpGet(ACCESS_DOMAIN, '/', { Cookie: cookie });
    expect(refused.status).toBe(302);
    expect(String(refused.headers['location'])).toContain('/portal');

    await callTool('delete_proxy_host', { id: createdHostId });
    createdHostId = null;
  });

  test('enforces origin, transport, step-up scope, refresh reuse, and code replay protections', async ({ page }) => {
    expect(clientId).toBeTruthy();
    expect(writeAccessToken).toBeTruthy();
    expect(writeCode).toBeTruthy();
    expect(writeVerifier).toBeTruthy();

    // Cross-origin Origin header rejected (DNS rebinding defence).
    const badOrigin = await page.request.post(MCP_URL, {
      headers: mcpHeaders(writeAccessToken!, { Origin: 'https://evil.example.com' }),
      data: { jsonrpc: '2.0', id: 10, method: 'tools/list' },
    });
    expect(badOrigin.status()).toBe(403);

    // access_token in query string rejected.
    const queryToken = await page.request.post(`${MCP_URL}?access_token=${writeAccessToken}`, {
      headers: mcpHeaders(),
      data: { jsonrpc: '2.0', id: 11, method: 'tools/list' },
    });
    expect(queryToken.status()).toBe(400);

    // Stateless endpoint answers 405 to GET and DELETE.
    for (const method of ['get', 'delete'] as const) {
      const res = await page.request[method](MCP_URL, {
        headers: { Authorization: `Bearer ${writeAccessToken}` },
      });
      expect(res.status(), method).toBe(405);
    }

    // Duplicate form parameters rejected (HTTP parameter pollution defence).
    const dup = await page.request.post(`${API_ORIGIN}/api/oauth/token`, {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      data: `grant_type=authorization_code&client_id=${clientId}&client_id=other`,
    });
    expect(dup.status()).toBe(400);
    expect(await dup.json()).toMatchObject({ error: 'invalid_request' });

    // Mint a mcp.read token for step-up and refresh rotation checks.
    const readPkce = pkce();
    const consent = await page.request.post(`${API_ORIGIN}/api/oauth/authorize`, {
      headers: { Origin: API_ORIGIN, Accept: 'application/json' },
      form: {
        client_id: clientId!,
        redirect_uri: REDIRECT_URI,
        response_type: 'code',
        code_challenge: readPkce.challenge,
        code_challenge_method: 'S256',
        scope: 'mcp.read',
        resource: MCP_URL,
        state: 'read-state',
        decision: 'allow',
      },
    });
    expect(consent.status()).toBe(200);
    const { redirectTo } = (await consent.json()) as { redirectTo: string };
    const readCode = new URL(redirectTo).searchParams.get('code')!;

    const readExchange = await page.request.post(`${API_ORIGIN}/api/oauth/token`, {
      form: {
        grant_type: 'authorization_code',
        client_id: clientId!,
        code: readCode,
        redirect_uri: REDIRECT_URI,
        code_verifier: readPkce.verifier,
        resource: MCP_URL,
      },
    });
    expect(readExchange.status()).toBe(200);
    const readTokens = (await readExchange.json()) as { access_token: string; refresh_token: string };

    // Step-up scope challenge when a read token calls a write tool.
    const stepUp = await page.request.post(MCP_URL, {
      headers: mcpHeaders(readTokens.access_token),
      data: {
        jsonrpc: '2.0',
        id: 12,
        method: 'tools/call',
        params: {
          name: 'create_proxy_host',
          arguments: { name: 'Denied', domains: ['denied.test'], upstreams: ['echo-server:8080'] },
        },
      },
    });
    expect(stepUp.status()).toBe(403);
    const stepUpHeader = stepUp.headers()['www-authenticate'] ?? '';
    expect(stepUpHeader).toContain('error="insufficient_scope"');
    expect(stepUpHeader).toContain('proxy_hosts:write');

    // Refresh token rotation & reuse detection.
    const rotatedRes = await page.request.post(`${API_ORIGIN}/api/oauth/token`, {
      form: {
        grant_type: 'refresh_token',
        client_id: clientId!,
        refresh_token: readTokens.refresh_token,
      },
    });
    expect(rotatedRes.status()).toBe(200);
    const rotated = (await rotatedRes.json()) as { access_token: string };

    const checkRotated = await page.request.post(MCP_URL, {
      headers: mcpHeaders(rotated.access_token),
      data: { jsonrpc: '2.0', id: 13, method: 'ping' },
    });
    expect(checkRotated.status()).toBe(200);

    const reused = await page.request.post(`${API_ORIGIN}/api/oauth/token`, {
      form: {
        grant_type: 'refresh_token',
        client_id: clientId!,
        refresh_token: readTokens.refresh_token,
      },
    });
    expect(reused.status()).toBe(400);
    expect(await reused.json()).toMatchObject({ error: 'invalid_grant' });

    const afterReuse = await page.request.post(MCP_URL, {
      headers: mcpHeaders(rotated.access_token),
      data: { jsonrpc: '2.0', id: 14, method: 'ping' },
    });
    expect(afterReuse.status()).toBe(401);

    // Authorization code replay revokes the issued token family.
    const replay = await page.request.post(`${API_ORIGIN}/api/oauth/token`, {
      form: {
        grant_type: 'authorization_code',
        client_id: clientId!,
        code: writeCode!,
        redirect_uri: REDIRECT_URI,
        code_verifier: writeVerifier!,
        resource: MCP_URL,
      },
    });
    expect(replay.status()).toBe(400);
    expect(await replay.json()).toMatchObject({ error: 'invalid_grant' });

    const afterReplay = await page.request.post(MCP_URL, {
      headers: mcpHeaders(writeAccessToken!),
      data: { jsonrpc: '2.0', id: 15, method: 'ping' },
    });
    expect(afterReplay.status()).toBe(401);
  });

  test('manages connections and availability switches from /mcp', async ({ page }) => {
    expect(clientId).toBeTruthy();

    // Mint a fresh connection to disconnect via the UI.
    const uiPkce = pkce();
    const consent = await page.request.post(`${API_ORIGIN}/api/oauth/authorize`, {
      headers: { Origin: API_ORIGIN, Accept: 'application/json' },
      form: {
        client_id: clientId!,
        redirect_uri: REDIRECT_URI,
        response_type: 'code',
        code_challenge: uiPkce.challenge,
        code_challenge_method: 'S256',
        scope: 'mcp.read',
        resource: MCP_URL,
        decision: 'allow',
      },
    });
    expect(consent.status()).toBe(200);
    const { redirectTo } = (await consent.json()) as { redirectTo: string };
    const code = new URL(redirectTo).searchParams.get('code')!;
    const exchanged = await page.request.post(`${API_ORIGIN}/api/oauth/token`, {
      form: {
        grant_type: 'authorization_code',
        client_id: clientId!,
        code,
        redirect_uri: REDIRECT_URI,
        code_verifier: uiPkce.verifier,
        resource: MCP_URL,
      },
    });
    expect(exchanged.status()).toBe(200);
    const { access_token: liveToken } = (await exchanged.json()) as { access_token: string };

    await page.goto('/mcp');
    await expect(page.getByRole('heading', { level: 1, name: 'MCP server' })).toBeVisible();
    await expect(page.getByText(MCP_URL).first()).toBeVisible();
    await expect(page.getByText(CLIENT_NAME).first()).toBeVisible();

    // Verify the redesigned Capabilities section (tabs + search auto-expand).
    await expect(page.getByRole('heading', { level: 2, name: 'Capabilities' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Tools (52)' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Resources (14)' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Prompts (4)' })).toBeVisible();

    await page.getByRole('button', { name: 'Resources (14)' }).click();
    await expect(page.getByText('ingressi://settings')).toBeVisible();

    await page.getByRole('button', { name: 'Prompts (4)' }).click();
    await expect(page.getByText('review_proxy_host')).toBeVisible();

    await page.getByRole('button', { name: 'Tools (52)' }).click();
    const toolSearch = page.getByRole('searchbox', { name: 'Filter MCP tools' });
    await toolSearch.fill('get_waf_settings');
    await expect(page.getByText('WAF & security')).toBeVisible();
    await expect(page.getByText('get_waf_settings', { exact: true })).toBeVisible();
    await toolSearch.fill('');

    page.once('dialog', (dialog) => dialog.accept());
    const [deleteResp] = await Promise.all([
      page.waitForResponse((resp) => resp.url().includes('/api/v1/mcp/connections/') && resp.request().method() === 'DELETE'),
      page.getByRole('button', { name: 'Disconnect' }).first().click(),
    ]);
    expect(deleteResp.status()).toBe(200);

    const afterDisconnect = await page.request.post(MCP_URL, {
      headers: mcpHeaders(liveToken),
      data: { jsonrpc: '2.0', id: 20, method: 'ping' },
    });
    expect(afterDisconnect.status()).toBe(401);

    // Disable dynamic client registration.
    const [regOffResp] = await Promise.all([
      page.waitForResponse((resp) => resp.url().includes('/api/v1/mcp/settings') && resp.request().method() === 'PUT'),
      page.locator('#mcp-registration').click(),
    ]);
    expect(regOffResp.status()).toBe(200);

    const asMeta = await page.request.get(`${API_ORIGIN}/.well-known/oauth-authorization-server`);
    expect(asMeta.status()).toBe(200);
    const asDoc = (await asMeta.json()) as Record<string, unknown>;
    expect(asDoc.registration_endpoint).toBeUndefined();

    const blockedReg = await page.request.post(`${API_ORIGIN}/api/oauth/register`, {
      headers: { 'Content-Type': 'application/json' },
      data: { client_name: 'Blocked', redirect_uris: [REDIRECT_URI], token_endpoint_auth_method: 'none' },
    });
    expect(blockedReg.status()).toBe(403);

    // Disable MCP server completely.
    const [serverOffResp] = await Promise.all([
      page.waitForResponse((resp) => resp.url().includes('/api/v1/mcp/settings') && resp.request().method() === 'PUT'),
      page.locator('#mcp-enabled').click(),
    ]);
    expect(serverOffResp.status()).toBe(200);

    const disabledMcp = await page.request.post(MCP_URL, {
      headers: mcpHeaders(),
      data: { jsonrpc: '2.0', id: 21, method: 'ping' },
    });
    expect(disabledMcp.status()).toBe(404);

    const disabledMeta = await page.request.get(`${API_ORIGIN}/.well-known/oauth-protected-resource`);
    expect(disabledMeta.status()).toBe(404);
  });
});
