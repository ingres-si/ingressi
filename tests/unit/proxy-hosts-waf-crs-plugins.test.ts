/**
 * Per-host bundled OWASP CRS rule-exclusion plugins (#149) validated and
 * normalized by proxy-hosts model writes.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { TestDb } from '../helpers/db';

const ctx = vi.hoisted(() => ({ db: null as unknown as TestDb }));

vi.mock('../../src/lib/db', async () => {
  const { createTestDb } = await import('../helpers/db');
  ctx.db = createTestDb();
  return (await import('../helpers/db-module')).mockDbModule(() => ctx.db);
});

vi.mock('../../src/lib/caddy', () => ({
  applyCaddyConfig: vi.fn().mockResolvedValue({ ok: true }),
}));

vi.mock('../../src/lib/audit', () => ({
  logAuditEvent: vi.fn(),
}));

import {
  createProxyHost,
  updateProxyHost,
  getProxyHost,
  type ProxyHostInput,
  type WafHostConfig,
} from '../../src/lib/models/proxy-hosts';
import { ApiValidationError } from '../../src/lib/api-errors';
import * as schema from '../../src/lib/db/schema';

beforeEach(async () => {
  await ctx.db.delete(schema.proxyHosts);
  await ctx.db.delete(schema.users).catch(() => {});
  await ctx.db.insert(schema.users).values({
    id: 1,
    email: 'test@example.com',
    name: 'Test User',
    role: 'admin',
    provider: 'credentials',
    subject: 'test',
    status: 'active',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  });
});

function hostInput(waf: WafHostConfig, name = 'crs-host'): ProxyHostInput {
  return {
    name,
    domains: [`${name}.example.com`],
    upstreams: ['10.0.0.5:8080'],
    waf,
  };
}

const validWaf: WafHostConfig = { enabled: true, waf_mode: 'merge', load_owasp_crs: true };

describe('per-host WAF CRS plugins', () => {
  it('persists normalized plugin IDs in canonical order on create', async () => {
    const host = await createProxyHost(
      hostInput({ ...validWaf, crs_plugins: ['wordpress', 'nextcloud', 'nextcloud'] }),
      1
    );

    const fetched = await getProxyHost(host.id);
    expect(fetched?.waf?.crs_plugins).toEqual(['nextcloud', 'wordpress']);
  });

  it('rejects unknown or traversal plugin IDs on create', async () => {
    await expect(
      createProxyHost(
        hostInput({ ...validWaf, crs_plugins: ['../evil' as never] }, 'traversal'),
        1
      )
    ).rejects.toThrow(ApiValidationError);

    await expect(
      createProxyHost(
        hostInput({ ...validWaf, crs_plugins: ['custom' as never] }, 'custom-plugin'),
        1
      )
    ).rejects.toThrow(/unknown plugin/);
  });

  it('rejects unknown plugin IDs on update and leaves stored plugins intact', async () => {
    const host = await createProxyHost(
      hostInput({ ...validWaf, crs_plugins: ['nextcloud'] }, 'updated'),
      1
    );

    await expect(
      updateProxyHost(host.id, { waf: { ...validWaf, crs_plugins: ['../evil' as never] } }, 1)
    ).rejects.toThrow(/unknown plugin/);

    const fetched = await getProxyHost(host.id);
    expect(fetched?.waf?.crs_plugins).toEqual(['nextcloud']);
  });

  it('removes crs_plugins from stored meta when updated with an empty list', async () => {
    const host = await createProxyHost(
      hostInput({ ...validWaf, crs_plugins: ['nextcloud', 'phpmyadmin'] }, 'cleared'),
      1
    );

    await updateProxyHost(host.id, { waf: { ...validWaf, crs_plugins: [] } }, 1);

    const fetched = await getProxyHost(host.id);
    expect(fetched?.waf?.crs_plugins).toBeUndefined();
  });
});
