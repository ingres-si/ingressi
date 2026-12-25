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

import {
  buildAccessLogFilterFields,
  canonicalizeHeaderName,
  DEFAULT_REDACTED_HEADERS,
  DEFAULT_REDACTED_QUERY_PARAMS,
  parseRedactionListInput,
  resolveLoggingRedaction,
} from '../../src/lib/log-redaction';
import { buildCaddyDocument } from '../../src/lib/caddy';
import { saveLoggingSettings, saveWafSettings } from '../../src/lib/settings';
import * as schema from '../../src/lib/db/schema';

describe('log-redaction helpers', () => {
  it('canonicalizes HTTP header names like Go CanonicalMIMEHeaderKey', () => {
    expect(canonicalizeHeaderName('x-api-key')).toBe('X-Api-Key');
    expect(canonicalizeHeaderName('PRIVATE-TOKEN')).toBe('Private-Token');
    expect(canonicalizeHeaderName('  x-CSRF-token  ')).toBe('X-Csrf-Token');
  });

  it('parses comma- and newline-separated input lists', () => {
    expect(parseRedactionListInput('X-Foo, X-Bar\n X-Baz \n,')).toEqual(['X-Foo', 'X-Bar', 'X-Baz']);
    expect(parseRedactionListInput('')).toEqual([]);
    expect(parseRedactionListInput(null)).toEqual([]);
  });

  it('resolves built-in defaults when omitted and honors explicit empty arrays', () => {
    expect(resolveLoggingRedaction(null)).toEqual({
      headers: [...DEFAULT_REDACTED_HEADERS],
      queryParams: [...DEFAULT_REDACTED_QUERY_PARAMS],
    });
    expect(resolveLoggingRedaction({ enabled: true, format: 'json' })).toEqual({
      headers: [...DEFAULT_REDACTED_HEADERS],
      queryParams: [...DEFAULT_REDACTED_QUERY_PARAMS],
    });
    expect(resolveLoggingRedaction({
      enabled: true,
      format: 'json',
      redacted_headers: [],
      redacted_query_params: [],
    })).toEqual({
      headers: [],
      queryParams: [],
    });
    expect(resolveLoggingRedaction({
      enabled: true,
      format: 'json',
      redacted_headers: ['x-custom-token', 'X-CUSTOM-TOKEN'],
      redacted_query_params: ['sig', 'sig', 'Sig'],
    })).toEqual({
      headers: ['X-Custom-Token'],
      queryParams: ['sig', 'Sig'],
    });
  });

  it('drops invalid stored entries so Caddy filter paths cannot be injected', () => {
    expect(resolveLoggingRedaction({
      enabled: true,
      format: 'json',
      redacted_headers: ['request>uri', 'Bad Header', 'x-api-key'],
      redacted_query_params: ['a=b', 'foo&bar', 'token'],
    })).toEqual({
      headers: ['X-Api-Key'],
      queryParams: ['token'],
    });
    const fields = buildAccessLogFilterFields(
      ['request>uri', 'x-api-key'],
      ['a=b', 'token'],
      ['Payment-Signature']
    );
    expect(Object.keys(fields)).not.toContain('request>headers>request>uri');
    expect(Object.keys(fields)).not.toContain('request>headers>Request>uri');
  });

  it('always deletes x402 payment headers and applies query filters to request>uri and uri', () => {
    const fields = buildAccessLogFilterFields(
      ['x-api-key', 'payment-signature', 'X-Payment'],
      ['token', 'api_key'],
      ['Payment-Signature', 'X-Payment']
    );

    expect(fields['request>headers>Payment-Signature']).toEqual({ filter: 'delete' });
    expect(fields['request>headers>X-Payment']).toEqual({ filter: 'delete' });
    expect(fields['resp_headers>Payment-Signature']).toBeUndefined();
    expect(fields['resp_headers>X-Payment']).toBeUndefined();
    expect(fields['request>headers>X-Api-Key']).toEqual({ filter: 'replace', value: 'REDACTED' });
    expect(fields['resp_headers>X-Api-Key']).toEqual({ filter: 'replace', value: 'REDACTED' });

    const expectedQuery = {
      filter: 'query',
      actions: [
        { type: 'replace', parameter: 'token', value: 'REDACTED' },
        { type: 'replace', parameter: 'api_key', value: 'REDACTED' },
      ],
    };
    expect(fields['request>uri']).toEqual(expectedQuery);
    expect(fields['uri']).toEqual(expectedQuery);
  });
});

describe('buildCaddyDocument log redaction', () => {
  beforeEach(async () => {
    await ctx.db.delete(schema.proxyHosts);
    await ctx.db.delete(schema.settings);
  });

  it('applies default redactions to http_access and waf_rules when omitted', async () => {
    await saveLoggingSettings({ enabled: true, format: 'json' });
    const doc = (await buildCaddyDocument()) as any;

    const accessFields = doc.logging.logs.http_access.encoder.fields;
    expect(accessFields['request>headers>Payment-Signature']).toEqual({ filter: 'delete' });
    expect(accessFields['request>headers>X-Payment']).toEqual({ filter: 'delete' });
    for (const h of DEFAULT_REDACTED_HEADERS) {
      expect(accessFields[`request>headers>${h}`]).toEqual({ filter: 'replace', value: 'REDACTED' });
      expect(accessFields[`resp_headers>${h}`]).toEqual({ filter: 'replace', value: 'REDACTED' });
    }
    const expectedQuery = {
      filter: 'query',
      actions: DEFAULT_REDACTED_QUERY_PARAMS.map((parameter) => ({
        type: 'replace',
        parameter,
        value: 'REDACTED',
      })),
    };
    expect(accessFields['request>uri']).toEqual(expectedQuery);
    expect(accessFields['uri']).toEqual(expectedQuery);

    expect(doc.logging.logs.waf_rules.encoder).toEqual({
      format: 'filter',
      wrap: { format: 'json' },
      fields: { uri: expectedQuery },
    });
    expect(doc.apps.waf_audit_redaction).toBeUndefined();
  });

  it('honors explicit empty arrays (only x402 delete filters remain)', async () => {
    await saveLoggingSettings({
      enabled: true,
      format: 'json',
      redacted_headers: [],
      redacted_query_params: [],
    });
    const doc = (await buildCaddyDocument()) as any;

    expect(doc.logging.logs.http_access.encoder.fields).toEqual({
      'request>headers>Payment-Signature': { filter: 'delete' },
      'request>headers>X-Payment': { filter: 'delete' },
    });
    expect(doc.logging.logs.waf_rules.encoder).toEqual({ format: 'json' });
  });

  it('emits apps.waf_audit_redaction only when a WAF handler is active', async () => {
    const t = new Date().toISOString();
    await ctx.db.insert(schema.proxyHosts).values({
      name: 'app',
      domains: JSON.stringify(['app.example.com']),
      upstreams: JSON.stringify(['http://upstream:8080']),
      enabled: true,
      sslForced: false,
      hstsEnabled: false,
      hstsSubdomains: false,
      preserveHostHeader: false,
      skipHttpsHostnameValidation: false,
      meta: JSON.stringify({}),
      createdAt: t,
      updatedAt: t,
    });
    await saveLoggingSettings({
      enabled: true,
      format: 'json',
      redacted_headers: ['x-custom-secret'],
      redacted_query_params: ['auth_code'],
    });

    const withoutWaf = (await buildCaddyDocument()) as any;
    expect(withoutWaf.apps.waf_audit_redaction).toBeUndefined();

    await saveWafSettings({
      enabled: true,
      mode: 'On',
      load_owasp_crs: false,
      custom_directives: '',
    });
    const withWaf = (await buildCaddyDocument()) as any;
    expect(withWaf.apps.waf_audit_redaction).toEqual({
      headers: ['X-Custom-Secret'],
      query_params: ['auth_code'],
    });
    expect(withWaf.logging.logs.waf_rules.encoder).toEqual({ format: 'waf_rules_redacted' });
  });
});
