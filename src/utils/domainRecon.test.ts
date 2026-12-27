import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildDomainInfrastructurePrompt,
  fetchCrtShSubdomains,
  parseCrtShSubdomains,
  resolveDomainDnsRecords,
  runBackendDomainRecon,
  runDomainRecon,
  sanitizeDomainInput,
  type DnsPromisesLike,
} from './domainRecon';

describe('sanitizeDomainInput', () => {
  it('normalizes URLs, trailing dots, ports, and uppercase domains', () => {
    assert.deepEqual(sanitizeDomainInput('  HTTPS://Sub.Example.COM:443/path?x=1 '), {
      valid: true,
      normalized: 'sub.example.com',
    });
    assert.deepEqual(sanitizeDomainInput('example.org.'), {
      valid: true,
      normalized: 'example.org',
    });
  });

  it('rejects empty, malformed, or unsafe domain inputs', () => {
    assert.equal(sanitizeDomainInput('   ').valid, false);
    assert.equal(sanitizeDomainInput('localhost').valid, false);
    assert.equal(sanitizeDomainInput('bad domain.com').valid, false);
    assert.equal(sanitizeDomainInput('example.com; rm -rf /').valid, false);
  });
});

describe('resolveDomainDnsRecords', () => {
  it('resolves and normalizes A, AAAA, MX, TXT, and NS records', async () => {
    const mockDns: DnsPromisesLike = {
      resolve4: async () => ['93.184.216.34', '93.184.216.34'],
      resolve6: async () => ['2606:2800:220:1:248:1893:25c8:1946'],
      resolveMx: async () => [
        { exchange: 'alt1.aspmx.l.google.com.', priority: 20 },
        { exchange: 'ASPMX.L.GOOGLE.COM.', priority: 10 },
      ],
      resolveTxt: async () => [
        ['v=spf1 include:_spf.google.com ', '~all'],
        ['google-site-verification=abc123'],
      ],
      resolveNs: async () => ['B.IANA-SERVERS.NET.', 'a.iana-servers.net.'],
    };

    const { dns, warnings } = await resolveDomainDnsRecords({
      domain: 'example.com',
      dnsResolver: mockDns,
      timeoutMs: 500,
    });

    assert.deepEqual(warnings, []);
    assert.deepEqual(dns.A, ['93.184.216.34']);
    assert.deepEqual(dns.AAAA, ['2606:2800:220:1:248:1893:25c8:1946']);
    assert.deepEqual(dns.MX, [
      { exchange: 'aspmx.l.google.com', priority: 10 },
      { exchange: 'alt1.aspmx.l.google.com', priority: 20 },
    ]);
    assert.deepEqual(dns.TXT, [
      'v=spf1 include:_spf.google.com ~all',
      'google-site-verification=abc123',
    ]);
    assert.deepEqual(dns.NS, ['a.iana-servers.net', 'b.iana-servers.net']);
  });

  it('handles NXDOMAIN gracefully without throwing', async () => {
    const nxErr = Object.assign(new Error('queryA ENOTFOUND'), {
      code: 'ENOTFOUND',
    });
    const mockDns: DnsPromisesLike = {
      resolve4: async () => {
        throw nxErr;
      },
      resolve6: async () => {
        throw nxErr;
      },
      resolveMx: async () => {
        throw nxErr;
      },
      resolveTxt: async () => {
        throw nxErr;
      },
      resolveNs: async () => {
        throw nxErr;
      },
    };

    const { dns, warnings } = await resolveDomainDnsRecords({
      domain: 'nonexistent-domain-xyz.invalid',
      dnsResolver: mockDns,
      timeoutMs: 500,
    });

    assert.deepEqual(dns, { A: [], AAAA: [], MX: [], TXT: [], NS: [] });
    assert.ok(warnings.some((w) => w.includes('NXDOMAIN')));
  });

  it('isolates per-record DNS timeouts without blocking other records', async () => {
    const mockDns: DnsPromisesLike = {
      resolve4: async () => ['1.1.1.1'],
      resolve6: () => new Promise<string[]>(() => {}),
      resolveMx: async () => [],
      resolveTxt: async () => [],
      resolveNs: async () => ['ns1.example.com'],
    };

    const { dns, warnings } = await resolveDomainDnsRecords({
      domain: 'example.com',
      dnsResolver: mockDns,
      timeoutMs: 40,
    });

    assert.deepEqual(dns.A, ['1.1.1.1']);
    assert.deepEqual(dns.AAAA, []);
    assert.deepEqual(dns.NS, ['ns1.example.com']);
    assert.ok(warnings.some((w) => w.includes('timed out')));
  });
});

describe('parseCrtShSubdomains', () => {
  it('extracts unique subdomains, strips wildcards, splits multiline entries, and excludes unrelated hosts', () => {
    const rows = [
      {
        common_name: '*.api.example.com',
        name_value: 'example.com\nwww.example.com\n*.dev.example.com\nWWW.EXAMPLE.COM',
      },
      {
        common_name: 'mail.example.com.',
        name_value: 'otherdomain.com\nnotexample.com\nstatus.example.com',
      },
    ];

    const subdomains = parseCrtShSubdomains(rows, 'example.com');
    assert.deepEqual(subdomains, [
      'api.example.com',
      'dev.example.com',
      'mail.example.com',
      'status.example.com',
      'www.example.com',
    ]);
  });
});

describe('fetchCrtShSubdomains', () => {
  it('returns parsed subdomains on HTTP 200 JSON and handles rate-limit/timeout gracefully', async () => {
    const okFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify([{ name_value: 'cdn.example.com\napp.example.com' }]),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );

    const okRes = await fetchCrtShSubdomains({
      domain: 'example.com',
      fetchImpl: okFetch,
    });
    assert.deepEqual(okRes.subdomains, ['app.example.com', 'cdn.example.com']);
    assert.equal(okRes.warning, undefined);

    const rateLimitedFetch: typeof fetch = async () =>
      new Response('Too Many Requests', { status: 429 });
    const rlRes = await fetchCrtShSubdomains({
      domain: 'example.com',
      fetchImpl: rateLimitedFetch,
    });
    assert.deepEqual(rlRes.subdomains, []);
    assert.ok(rlRes.warning?.includes('HTTP 429'));
  });

  it('retries once on HTTP 404 and HTTP 503 before returning subdomains or warning', async () => {
    let calls404 = 0;
    const retry404Fetch: typeof fetch = async () => {
      calls404 += 1;
      if (calls404 === 1) {
        return new Response('Not Found', { status: 404 });
      }
      return new Response(
        JSON.stringify([{ name_value: 'api.example.com' }]),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };
    const res404 = await fetchCrtShSubdomains({
      domain: 'example.com',
      retryDelayMs: 0,
      fetchImpl: retry404Fetch,
    });
    assert.equal(calls404, 2);
    assert.deepEqual(res404.subdomains, ['api.example.com']);
    assert.equal(res404.warning, undefined);

    let calls503 = 0;
    const retry503Fetch: typeof fetch = async () => {
      calls503 += 1;
      if (calls503 === 1) {
        return new Response('Service Unavailable', { status: 503 });
      }
      return new Response(
        JSON.stringify([{ name_value: 'dev.example.com' }]),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };
    const res503 = await fetchCrtShSubdomains({
      domain: 'example.com',
      retryDelayMs: 0,
      fetchImpl: retry503Fetch,
    });
    assert.equal(calls503, 2);
    assert.deepEqual(res503.subdomains, ['dev.example.com']);
  });
});

describe('runDomainRecon', () => {
  it('combines DNS resolution and crt.sh subdomains into one structured payload', async () => {
    const mockDns: DnsPromisesLike = {
      resolve4: async () => ['93.184.216.34'],
      resolve6: async () => [],
      resolveMx: async () => [{ exchange: 'mail.example.com', priority: 10 }],
      resolveTxt: async () => [['v=spf1 -all']],
      resolveNs: async () => ['ns1.example.com'],
    };
    const mockFetch: typeof fetch = async () =>
      new Response(JSON.stringify([{ name_value: 'portal.example.com' }]), {
        status: 200,
      });

    const res = await runDomainRecon({
      domain: 'https://EXAMPLE.COM/',
      dnsResolver: mockDns,
      fetchImpl: mockFetch,
    });

    assert.equal(res.domain, 'example.com');
    assert.deepEqual(res.dns.A, ['93.184.216.34']);
    assert.deepEqual(res.subdomains, ['portal.example.com']);
  });
});

describe('buildDomainInfrastructurePrompt', () => {
  it('embeds exact requested infrastructure prompt and caps subdomains at top 20', () => {
    const manySubdomains = Array.from(
      { length: 30 },
      (_, idx) => `sub-${String(idx + 1).padStart(2, '0')}.example.com`,
    );

    const prompt = buildDomainInfrastructurePrompt({
      domain: 'example.com',
      dns: {
        A: ['93.184.216.34'],
        AAAA: [],
        MX: [{ exchange: 'aspmx.l.google.com', priority: 10 }],
        TXT: ['v=spf1 include:_spf.google.com ~all'],
        NS: ['ns1.cloudflare.com'],
      },
      subdomains: manySubdomains,
    });

    assert.ok(
      prompt.includes(
        "Based on these DNS records and subdomains, identify the likely hosting provider, email provider (e.g., Google Workspace, Microsoft 365), CDN, and any notable third-party services. Infer the organization's infrastructure footprint and any potential security postures (e.g., missing SPF/DMARC records).",
      ),
    );
    assert.ok(prompt.includes('showing top 20 of 30'));
    assert.ok(prompt.includes('- sub-20.example.com'));
    assert.ok(!prompt.includes('- sub-21.example.com'));
  });
});

describe('runBackendDomainRecon', () => {
  it('POSTs domain to /api/osint/domain-recon and parses response', async () => {
    let capturedUrl = '';
    let capturedBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      capturedBody = String(init?.body ?? '');
      return new Response(
        JSON.stringify({
          domain: 'example.com',
          dns: { A: ['93.184.216.34'], AAAA: [], MX: [], TXT: [], NS: [] },
          subdomains: ['www.example.com'],
          warnings: [],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const res = await runBackendDomainRecon({
      domain: 'example.com',
      fetchImpl: mockFetch,
    });

    assert.equal(capturedUrl, '/api/osint/domain-recon');
    assert.deepEqual(JSON.parse(capturedBody), { domain: 'example.com' });
    assert.deepEqual(res.subdomains, ['www.example.com']);
  });
});
