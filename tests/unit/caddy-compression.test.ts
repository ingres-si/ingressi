/**
 * Per-host response compression toggle (issue #434): buildEncodeHandler(),
 * persistence in proxy_hosts.meta, input validation, and placement of Caddy's
 * encode handler inside generated proxy routes.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { TestDb } from '../helpers/db';

const ctx = vi.hoisted(() => ({ db: null as unknown as TestDb }));

vi.mock('../../src/lib/db', async () => {
  const { createTestDb } = await import('../helpers/db');
  ctx.db = createTestDb();
  return (await import('../helpers/db-module')).mockDbModule(() => ctx.db);
});

vi.mock('../../src/lib/caddy', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/lib/caddy')>();
  return { ...actual, applyCaddyConfig: vi.fn().mockResolvedValue({ ok: true }) };
});

vi.mock('../../src/lib/audit', () => ({ logAuditEvent: vi.fn() }));

// Import model and settings before caddy (see caddy-test-mock-import-order).
import {
  createProxyHost,
  updateProxyHost,
  getProxyHost,
  type ProxyHostInput,
} from '../../src/lib/models/proxy-hosts';
import { ApiValidationError } from '../../src/lib/api-errors';
import { buildCaddyDocument, buildEncodeHandler } from '../../src/lib/caddy';
import * as schema from '../../src/lib/db/schema';
import { eq } from 'drizzle-orm';

interface Route {
  match?: Array<Record<string, unknown>>;
  handle?: Array<Record<string, unknown>>;
  terminal?: boolean;
}

const serverRoutes = (doc: unknown): Route[] =>
  (doc as { apps?: { http?: { servers?: { ingressi?: { routes?: Route[] } } } } }).apps?.http?.servers?.ingressi?.routes ?? [];

const hostRoutes = (doc: unknown, domain: string): Route[] =>
  serverRoutes(doc).filter((route) => ((route.match?.[0]?.host as string[] | undefined) ?? []).includes(domain));

const isEncodeHandler = (handler: Record<string, unknown>): boolean => handler.handler === 'encode';

const baseInput = (overrides: Partial<ProxyHostInput> = {}): ProxyHostInput => ({
  name: 'compressed-host',
  domains: ['compress.example.com'],
  upstreams: ['10.0.0.5:8080'],
  ...overrides,
});

async function rawMeta(id: number): Promise<Record<string, unknown> | null> {
  const row = await ctx.db.query.proxyHosts.findFirst({ where: eq(schema.proxyHosts.id, id) });
  return row?.meta ? JSON.parse(row.meta) : null;
}

beforeEach(async () => {
  await ctx.db.delete(schema.proxyHosts);
  await ctx.db.delete(schema.accessLists).catch(() => {});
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

describe('buildEncodeHandler', () => {
  it('returns Caddy encode handler with zstd and gzip preferences', () => {
    expect(buildEncodeHandler()).toEqual({
      handler: 'encode',
      encodings: { zstd: {}, gzip: {} },
      prefer: ['zstd', 'gzip'],
    });
  });
});

describe('proxy host compression persistence', () => {
  it('defaults to false and omits compression from meta JSON', async () => {
    const host = await createProxyHost(baseInput(), 1);
    expect(host.compression).toBe(false);
    expect(await rawMeta(host.id)).toBeNull();
  });

  it('persists compression: true on create and removes it when toggled off', async () => {
    const created = await createProxyHost(baseInput({ compression: true }), 1);
    expect(created.compression).toBe(true);
    expect((await rawMeta(created.id))?.compression).toBe(true);

    const fetched = await getProxyHost(created.id);
    expect(fetched?.compression).toBe(true);

    const updated = await updateProxyHost(created.id, { compression: false }, 1);
    expect(updated.compression).toBe(false);
    expect((await rawMeta(created.id))?.compression).toBeUndefined();
  });

  it('rejects non-boolean compression values', async () => {
    await expect(
      createProxyHost(baseInput({ compression: 'yes' as unknown as boolean }), 1)
    ).rejects.toThrow(ApiValidationError);
    await expect(
      createProxyHost(baseInput({ compression: 'yes' as unknown as boolean }), 1)
    ).rejects.toThrow('compression must be a boolean');
  });
});

describe('buildCaddyDocument compression handler placement', () => {
  it('emits no encode handler when compression is false', async () => {
    await createProxyHost(baseInput({ compression: false }), 1);
    const doc = await buildCaddyDocument();
    const routes = hostRoutes(doc, 'compress.example.com');
    expect(routes.length).toBeGreaterThan(0);
    for (const route of routes) {
      expect((route.handle ?? []).some(isEncodeHandler)).toBe(false);
    }
  });

  it('emits encode after WAF/access/path blocks/redirects and before custom pre-handlers and reverse_proxy, skipping sslForced 308', async () => {
    const [list] = await ctx.db
      .insert(schema.accessLists)
      .values({
        name: 'Office',
        defaultAction: 'allow',
        denyStatus: 403,
        failClosed: false,
        skipAuthForAllowed: false,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      })
      .returning();
    await ctx.db.insert(schema.accessListRules).values({
      accessListId: list.id,
      position: 0,
      action: 'deny',
      kind: 'ip',
      matchValues: JSON.stringify(['203.0.113.10']),
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    });

    await createProxyHost(
      baseInput({
        compression: true,
        sslForced: true,
        accessListId: list.id,
        waf: { enabled: true, mode: 'On', waf_mode: 'override' },
        pathBlocks: [{ path: '/blocked', status: 403 }],
        redirects: [{ from: '/old', to: '/new', status: 302 }],
        customPreHandlersJson: JSON.stringify([{ handler: 'headers', response: { set: { 'X-Custom': ['1'] } } }]),
      }),
      1
    );

    const doc = await buildCaddyDocument();
    const routes = hostRoutes(doc, 'compress.example.com');

    const redirectRoute = routes.find((r) => String(r.match?.[0]?.expression ?? '').includes('"http"'));
    expect(redirectRoute).toBeDefined();
    expect((redirectRoute?.handle ?? []).some(isEncodeHandler)).toBe(false);

    const mainRoute = routes.find((r) => !r.match?.[0]?.expression);
    expect(mainRoute).toBeDefined();
    const handlers = mainRoute!.handle ?? [];
    const encodeIndex = handlers.findIndex(isEncodeHandler);
    expect(encodeIndex).toBeGreaterThan(-1);
    expect(handlers[encodeIndex]).toEqual(buildEncodeHandler());

    const wafIndex = handlers.findIndex((h) => h.handler === 'waf');
    const accessListIndex = handlers.findIndex((h) => h.handler === 'invoke');
    const subrouteIndexes = handlers.flatMap((h, i) => (h.handler === 'subroute' ? [i] : []));
    const customIndex = handlers.findIndex(
      (h) => h.handler === 'headers' && Boolean((h.response as { set?: Record<string, unknown> } | undefined)?.set?.['X-Custom'])
    );
    const proxyIndex = handlers.findIndex((h) => h.handler === 'reverse_proxy');

    expect(wafIndex).toBeGreaterThan(-1);
    expect(wafIndex).toBeLessThan(encodeIndex);
    expect(accessListIndex).toBeGreaterThan(-1);
    expect(accessListIndex).toBeLessThan(encodeIndex);
    expect(subrouteIndexes.length).toBeGreaterThanOrEqual(2);
    for (const idx of subrouteIndexes) {
      expect(idx).toBeLessThan(encodeIndex);
    }
    expect(customIndex).toBeGreaterThan(encodeIndex);
    expect(proxyIndex).toBeGreaterThan(customIndex);
  });

  it('emits encode on both location rules and catch-all routes', async () => {
    await createProxyHost(
      baseInput({
        compression: true,
        sslForced: false,
        locationRules: [{ path: '/api/*', upstreams: ['10.0.0.9:9000'] }],
      }),
      1
    );

    const doc = await buildCaddyDocument();
    const routes = hostRoutes(doc, 'compress.example.com');
    const locationRoute = routes.find((r) => ((r.match?.[0]?.path as string[] | undefined) ?? []).includes('/api/*'));
    const mainRoute = routes.find((r) => !r.match?.[0]?.path);

    expect(locationRoute).toBeDefined();
    expect(mainRoute).toBeDefined();
    expect((locationRoute!.handle ?? []).some(isEncodeHandler)).toBe(true);
    expect((mainRoute!.handle ?? []).some(isEncodeHandler)).toBe(true);
  });

  it('emits encode on both forward-auth and bypass-source routes', async () => {
    await createProxyHost(
      baseInput({
        compression: true,
        sslForced: false,
        forwardAuth: {
          enabled: true,
          provider: 'authelia',
          authUpstream: 'http://authelia:9091',
          authEndpoint: '/api/authz/forward-auth',
          copyHeaders: ['Remote-User'],
          bypassSources: ['10.0.0.0/24'],
        },
      }),
      1
    );

    const doc = await buildCaddyDocument();
    const routes = hostRoutes(doc, 'compress.example.com');
    const bypassRoute = routes.find((r) => 'remote_ip' in (r.match?.[0] ?? {}) || 'client_ip' in (r.match?.[0] ?? {}));
    const authRoute = routes.find((r) => !('remote_ip' in (r.match?.[0] ?? {})) && !('client_ip' in (r.match?.[0] ?? {})));

    expect(bypassRoute).toBeDefined();
    expect(authRoute).toBeDefined();
    expect((bypassRoute!.handle ?? []).some(isEncodeHandler)).toBe(true);
    expect((authRoute!.handle ?? []).some(isEncodeHandler)).toBe(true);
  });
});
