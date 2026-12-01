import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildIpContextPrompt,
  IpIntelError,
  parseIpApiResponse,
  parseRdapResponse,
  runBackendIpIntel,
  runIpIntel,
  validatePublicIp,
} from './ipIntel';

const jsonResponse = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

describe('validatePublicIp', () => {
  it('accepts valid public IPv4 and IPv6 addresses', () => {
    assert.deepEqual(validatePublicIp(' 8.8.8.8 '), {
      valid: true,
      normalized: '8.8.8.8',
      version: 4,
    });
    assert.deepEqual(validatePublicIp('[2001:4860:4860::8888]'), {
      valid: true,
      normalized: '2001:4860:4860::8888',
      version: 6,
    });
  });

  it('rejects malformed IPs with INVALID_IP', () => {
    for (const bad of ['', 'example.com', '999.1.1.1', '1.2.3', '01.2.3.4', '2001:::1']) {
      const res = validatePublicIp(bad);
      assert.equal(res.valid, false, `Expected "${bad}" to fail`);
      assert.equal(res.code, 'INVALID_IP');
    }
  });

  it('rejects private, loopback, and reserved IPs with PRIVATE_IP_BLOCKED', () => {
    for (const priv of [
      '127.0.0.1',
      '10.0.0.1',
      '172.16.5.10',
      '192.168.1.50',
      '169.254.169.254',
      '0.0.0.0',
      '::1',
      'fd12:3456:789a::1',
      'fe80::1',
    ]) {
      const res = validatePublicIp(priv);
      assert.equal(res.valid, false, `Expected "${priv}" to be blocked`);
      assert.equal(res.code, 'PRIVATE_IP_BLOCKED');
    }
  });
});

describe('parseIpApiResponse & parseRdapResponse', () => {
  it('extracts geolocation, Google Maps URL, ISP/Org/ASN, and flags from ip-api.com', () => {
    const parsed = parseIpApiResponse({
      status: 'success',
      country: 'United States',
      regionName: 'Virginia',
      city: 'Ashburn',
      lat: 39.03,
      lon: -77.5,
      isp: 'Google LLC',
      org: 'Google Public DNS',
      as: 'AS15169 Google LLC',
      mobile: false,
      proxy: true,
      hosting: true,
    });

    assert.equal(parsed.warning, undefined);
    assert.equal(parsed.geolocation.country, 'United States');
    assert.equal(parsed.geolocation.city, 'Ashburn');
    assert.equal(parsed.geolocation.mapsUrl, 'https://www.google.com/maps?q=39.03,-77.5');
    assert.equal(parsed.network.asn, 'AS15169 Google LLC');
    assert.equal(parsed.network.hosting, true);
    assert.equal(parsed.network.proxy, true);
    assert.equal(parsed.network.mobile, false);
  });

  it('extracts network name, CIDR block, registration date, and nested RDAP abuse email', () => {
    const reg = parseRdapResponse({
      name: 'GOGL',
      handle: 'NET-8-8-8-0-2',
      cidr0_cidrs: [{ v4prefix: '8.8.8.0', length: 24 }],
      events: [
        { eventAction: 'last changed', eventDate: '2023-12-28T17:24:56-05:00' },
        { eventAction: 'registration', eventDate: '2023-12-28T17:24:33-05:00' },
      ],
      entities: [
        {
          roles: ['registrant'],
          vcardArray: ['vcard', [['email', {}, 'text', 'noc@google.com']]],
          entities: [
            {
              roles: ['abuse'],
              vcardArray: [
                'vcard',
                [['email', {}, 'text', 'network-abuse@google.com']],
              ],
            },
          ],
        },
      ],
    });

    assert.equal(reg.networkName, 'GOGL');
    assert.equal(reg.cidr, '8.8.8.0/24');
    assert.equal(reg.registrationDate, '2023-12-28T17:24:33-05:00');
    assert.equal(reg.abuseContact, 'network-abuse@google.com');
  });

  it('falls back to startAddress - endAddress when cidr0_cidrs is absent', () => {
    const reg = parseRdapResponse({
      name: 'EXAMPLE-NET',
      startAddress: '93.184.216.0',
      endAddress: '93.184.216.255',
    });
    assert.equal(reg.cidr, '93.184.216.0 - 93.184.216.255');
  });
});

describe('runIpIntel', () => {
  it('merges ip-api.com and rdap.org responses in parallel', async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes('ip-api.com')) {
        return jsonResponse({
          status: 'success',
          country: 'United States',
          regionName: 'Virginia',
          city: 'Ashburn',
          lat: 39.03,
          lon: -77.5,
          isp: 'Google LLC',
          org: 'Google Public DNS',
          as: 'AS15169 Google LLC',
          mobile: false,
          proxy: false,
          hosting: true,
        });
      }
      return jsonResponse({
        name: 'GOGL',
        cidr0_cidrs: [{ v4prefix: '8.8.8.0', length: 24 }],
        events: [{ eventAction: 'registration', eventDate: '2023-12-28T17:24:33-05:00' }],
        entities: [
          {
            roles: ['abuse'],
            vcardArray: ['vcard', [['email', {}, 'text', 'network-abuse@google.com']]],
          },
        ],
      });
    };

    const res = await runIpIntel({ ip: '8.8.8.8', fetchImpl: mockFetch });
    assert.equal(res.ip, '8.8.8.8');
    assert.equal(res.version, 4);
    assert.equal(res.geolocation.city, 'Ashburn');
    assert.equal(res.registration.cidr, '8.8.8.0/24');
    assert.equal(res.registration.abuseContact, 'network-abuse@google.com');
    assert.deepEqual(res.warnings, []);
  });

  it('returns partial data with warning if rdap.org times out while ip-api.com succeeds', async () => {
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.includes('ip-api.com')) {
        return jsonResponse({
          status: 'success',
          country: 'Germany',
          regionName: 'Hesse',
          city: 'Frankfurt',
          lat: 50.11,
          lon: 8.68,
          isp: 'Hetzner Online GmbH',
          org: 'Hetzner',
          as: 'AS24940 Hetzner Online GmbH',
          mobile: false,
          proxy: false,
          hosting: true,
        });
      }
      return await new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          const err = new Error('Aborted');
          err.name = 'AbortError';
          reject(err);
        });
      });
    };

    const res = await runIpIntel({
      ip: '1.1.1.1',
      fetchImpl: mockFetch,
      timeoutMs: 40,
    });
    assert.equal(res.geolocation.city, 'Frankfurt');
    assert.equal(res.registration.networkName, null);
    assert.ok(res.warnings.some((w) => w.includes('rdap.org')));
  });

  it('throws 504 UPSTREAM_TIMEOUT when both lookups time out', async () => {
    const hangingFetch: typeof fetch = (_input, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          const err = new Error('Aborted');
          err.name = 'AbortError';
          reject(err);
        });
      });

    await assert.rejects(
      () => runIpIntel({ ip: '8.8.8.8', fetchImpl: hangingFetch, timeoutMs: 30 }),
      (err: unknown) =>
        err instanceof IpIntelError &&
        err.status === 504 &&
        err.code === 'UPSTREAM_TIMEOUT',
    );
  });
});

describe('buildIpContextPrompt & runBackendIpIntel', () => {
  it('embeds exact requested LLM prompt with geolocation, ASN, flags, and RDAP fields', () => {
    const prompt = buildIpContextPrompt({
      ip: '8.8.8.8',
      version: 4,
      geolocation: {
        country: 'United States',
        region: 'Virginia',
        city: 'Ashburn',
        lat: 39.03,
        lon: -77.5,
        mapsUrl: 'https://www.google.com/maps?q=39.03,-77.5',
      },
      network: {
        isp: 'Google LLC',
        org: 'Google Public DNS',
        asn: 'AS15169 Google LLC',
        mobile: false,
        proxy: true,
        hosting: true,
      },
      registration: {
        networkName: 'GOGL',
        cidr: '8.8.8.0/24',
        registrationDate: '2023-12-28T17:24:33-05:00',
        abuseContact: 'network-abuse@google.com',
      },
      warnings: [],
    });

    assert.ok(
      prompt.includes(
        "Based on this IP's geolocation, ISP, ASN, and hosting/proxy flags, infer the likely nature of this IP. Is it a residential connection, a corporate VPN, a cloud hosting provider, or a known malicious proxy? Note any mismatches between the geolocation and the registered network block.",
      ),
    );
    assert.ok(prompt.includes('AS15169 Google LLC'));
    assert.ok(prompt.includes('Hosting, Proxy'));
    assert.ok(prompt.includes('8.8.8.0/24'));
  });

  it('POSTs { ip } to /api/osint/ip-intel', async () => {
    let capturedUrl = '';
    let capturedBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      capturedBody = String(init?.body ?? '');
      return jsonResponse({
        ip: '8.8.8.8',
        version: 4,
        geolocation: {
          country: 'United States',
          region: 'Virginia',
          city: 'Ashburn',
          lat: 39.03,
          lon: -77.5,
          mapsUrl: 'https://www.google.com/maps?q=39.03,-77.5',
        },
        network: {
          isp: 'Google LLC',
          org: 'Google Public DNS',
          asn: 'AS15169 Google LLC',
          mobile: false,
          proxy: false,
          hosting: true,
        },
        registration: {
          networkName: 'GOGL',
          cidr: '8.8.8.0/24',
          registrationDate: '2023-12-28',
          abuseContact: 'network-abuse@google.com',
        },
        warnings: [],
      });
    };

    const res = await runBackendIpIntel({ ip: '8.8.8.8', fetchImpl: mockFetch });
    assert.equal(capturedUrl, '/api/osint/ip-intel');
    assert.deepEqual(JSON.parse(capturedBody), { ip: '8.8.8.8' });
    assert.equal(res.registration.networkName, 'GOGL');
  });
});
