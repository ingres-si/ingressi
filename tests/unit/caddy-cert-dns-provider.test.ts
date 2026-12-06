import { describe, it, expect, vi, beforeEach } from 'vitest';

// Use the real caddy module (it is globally mocked in setup.vitest.ts).
vi.unmock('@/src/lib/caddy');

vi.mock('@/src/lib/settings', async (orig) => {
  const actual = await orig<typeof import('@/src/lib/settings')>();
  return { ...actual, getDnsProviderSettings: vi.fn() };
});

import { buildTlsAutomation, collectCertificateUsage } from '@/src/lib/caddy';
import { getDnsProviderSettings } from '@/src/lib/settings';

const NO_DNS = { enabled: false, resolvers: [] };

// providerOptions is stored in the database as a JSON string.
function managedCert(providerOptions: string | null) {
  return new Map<number, any>([
    [
      1,
      {
        certificate: {
          id: 1,
          type: 'managed',
          autoRenew: true,
          domainNames: 'managed.example.com',
          providerOptions,
        },
        domains: new Set(['managed.example.com']),
      },
    ],
  ]);
}

async function managedIssuer(providerOptions: string | null) {
  const result = await buildTlsAutomation(managedCert(providerOptions), new Set(), {
    dnsSettings: NO_DNS,
    acmeSettings: {},
  });
  const policies = (result.tlsApp as any).automation.policies as any[];
  return policies[0].issuers[0];
}

describe('buildTlsAutomation — per-certificate DNS provider', () => {
  beforeEach(() => {
    vi.mocked(getDnsProviderSettings).mockResolvedValue({
      default: 'cloudflare',
      providers: {
        cloudflare: { api_token: 'cf-token' },
        godaddy: { api_token: 'key:secret' },
      },
    });
  });

  it('uses the certificate provider instead of the global default', async () => {
    const issuer = await managedIssuer(JSON.stringify({ provider: 'godaddy' }));
    expect(issuer.challenges.dns.provider).toMatchObject({
      name: 'godaddy',
      api_token: 'key:secret',
    });
  });

  it('falls back to the global default when the certificate has no override', async () => {
    const issuer = await managedIssuer(null);
    expect(issuer.challenges.dns.provider).toMatchObject({
      name: 'cloudflare',
      api_token: 'cf-token',
    });
  });

  it('falls back to the global default when the override names an unconfigured provider', async () => {
    const issuer = await managedIssuer(JSON.stringify({ provider: 'route53' }));
    expect(issuer.challenges.dns.provider.name).toBe('cloudflare');
  });

  it('falls back to the global default when the stored override is malformed', async () => {
    const issuer = await managedIssuer('{not-json');
    expect(issuer.challenges.dns.provider.name).toBe('cloudflare');
  });
});

describe('collectCertificateUsage + buildTlsAutomation — wildcard managed certificates (discussion #422)', () => {
  beforeEach(() => {
    vi.mocked(getDnsProviderSettings).mockResolvedValue({
      default: 'cloudflare',
      providers: {
        cloudflare: { api_token: 'cf-token' },
      },
    });
  });

  function makeHost(id: number, domains: string[], certificateId: number | null = null, enabled = 1): any {
    return {
      id,
      name: `Host ${id}`,
      domains: JSON.stringify(domains),
      certificateId,
      enabled,
    };
  }

  function makeManagedCert(id: number, domainNames: string[], autoRenew = 1, providerOptions: string | null = null): any {
    return {
      id,
      name: `Managed ${id}`,
      type: 'managed',
      domainNames: JSON.stringify(domainNames),
      autoRenew,
      providerOptions,
      certificatePem: null,
      privateKeyPem: null,
    };
  }

  it('automates wildcard managed cert domains when ACME proxy hosts are covered by it', async () => {
    const cert = makeManagedCert(1, ['example.com', '*.example.com']);
    const certs = new Map([[1, cert]]);
    const hosts = [
      makeHost(10, ['a.example.com'], null),
      makeHost(11, ['b.example.com'], null),
    ];

    const { usage, autoManagedDomains } = collectCertificateUsage(hosts, certs);
    expect(autoManagedDomains.size).toBe(0);
    expect(usage.has(1)).toBe(true);
    expect(Array.from(usage.get(1)!.domains).sort()).toEqual([
      '*.example.com',
      'a.example.com',
      'b.example.com',
      'example.com',
    ]);

    const result = await buildTlsAutomation(usage, autoManagedDomains, {
      dnsSettings: NO_DNS,
      acmeSettings: {},
    });
    expect(result.automateDomains).toEqual(['*.example.com', 'example.com']);
    const subjects = ((result.tlsApp as any).automation.policies as any[]).flatMap((p) => p.subjects);
    expect(subjects).toContain('*.example.com');
    expect(subjects).toContain('example.com');
  });

  it('automates wildcard managed cert domains when a proxy host selects it explicitly', async () => {
    const cert = makeManagedCert(1, ['example.com', '*.example.com']);
    const certs = new Map([[1, cert]]);
    const hosts = [makeHost(10, ['a.example.com'], 1)];

    const { usage, autoManagedDomains } = collectCertificateUsage(hosts, certs);
    const result = await buildTlsAutomation(usage, autoManagedDomains, {
      dnsSettings: NO_DNS,
      acmeSettings: {},
    });
    expect(result.automateDomains).toEqual(['*.example.com', 'example.com']);
  });

  it('does not automate an unused managed certificate or capture ACME hosts when autoRenew is off', async () => {
    const unused = makeManagedCert(1, ['unused.example.com', '*.unused.example.com'], 1);
    const noRenew = makeManagedCert(2, ['example.com', '*.example.com'], 0);
    const certs = new Map([
      [1, unused],
      [2, noRenew],
    ]);
    const hosts = [makeHost(10, ['a.example.com'], null)];

    const { usage, autoManagedDomains } = collectCertificateUsage(hosts, certs);
    expect(usage.size).toBe(0);
    expect(Array.from(autoManagedDomains)).toEqual(['a.example.com']);

    const result = await buildTlsAutomation(usage, autoManagedDomains, {
      dnsSettings: NO_DNS,
      acmeSettings: {},
    });
    expect(result.automateDomains).toEqual([]);
  });
});
