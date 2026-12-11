import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildRdapDomainUrl,
  buildWhoisRiskPrompt,
  formatDomainAge,
  formatRdapDate,
  isNewlyRegisteredDomain,
  parseRdapDomainResponse,
  runBackendWhoisLookup,
  runRdapDomainLookup,
  sanitizeWhoisDomain,
  WHOIS_RISK_ANALYSIS_PROMPT,
  WHOIS_USER_AGENT,
  WhoisLookupError,
} from './whoisIntel';
import {
  createOsintNode,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';

const SAMPLE_VERISIGN_RDAP = {
  objectClassName: 'domain',
  ldhName: 'GITHUB.COM',
  status: ['client delete prohibited', 'client transfer prohibited'],
  links: [
    {
      rel: 'self',
      href: 'https://rdap.verisign.com/com/v1/domain/github.com',
    },
  ],
  entities: [
    {
      objectClassName: 'entity',
      handle: '292',
      roles: ['registrar'],
      vcardArray: [
        'vcard',
        [
          ['version', {}, 'text', '4.0'],
          ['fn', {}, 'text', 'MarkMonitor Inc.'],
        ],
      ],
    },
  ],
  events: [
    { eventAction: 'registration', eventDate: '2007-10-09T18:20:50Z' },
    { eventAction: 'expiration', eventDate: '2028-10-09T18:20:50Z' },
    { eventAction: 'last changed', eventDate: '2026-09-07T09:22:52Z' },
  ],
  nameservers: [
    { objectClassName: 'nameserver', ldhName: 'DNS1.P08.NSONE.NET' },
  ],
};

const SAMPLE_THICK_RDAP_WITH_ORG = {
  objectClassName: 'domain',
  ldhName: 'acme-corp.org',
  entities: [
    {
      roles: ['registrar'],
      vcardArray: [
        'vcard',
        [
          ['version', {}, 'text', '4.0'],
          ['fn', {}, 'text', 'Cloudflare, Inc.'],
        ],
      ],
    },
    {
      roles: ['registrant'],
      vcardArray: [
        'vcard',
        [
          ['version', {}, 'text', '4.0'],
          ['org', {}, 'text', ['Acme Holdings Inc.', 'Security']],
          ['fn', {}, 'text', 'Domain Admin'],
        ],
      ],
    },
  ],
  events: [
    { eventAction: 'registration', eventDate: '2023-05-15T00:00:00Z' },
    { eventAction: 'expiration', eventDate: '2027-05-15T00:00:00Z' },
    { eventAction: 'last changed', eventDate: '2026-01-10T12:00:00Z' },
  ],
};

const SAMPLE_PRIVACY_PROXY_RDAP = {
  objectClassName: 'domain',
  ldhName: 'burner-login.xyz',
  entities: [
    {
      roles: ['registrar'],
      vcardArray: [
        'vcard',
        [
          ['version', {}, 'text', '4.0'],
          ['fn', {}, 'text', 'Namecheap, Inc.'],
        ],
      ],
    },
    {
      roles: ['registrant'],
      vcardArray: [
        'vcard',
        [
          ['version', {}, 'text', '4.0'],
          ['org', {}, 'text', 'Withheld for Privacy ehf'],
          ['fn', {}, 'text', 'REDACTED FOR PRIVACY'],
        ],
      ],
    },
  ],
  events: [
    { eventAction: 'registration', eventDate: '2026-10-20T00:00:00Z' },
    { eventAction: 'expiration', eventDate: '2027-10-20T00:00:00Z' },
  ],
};

describe('sanitizeWhoisDomain & buildRdapDomainUrl', () => {
  it('normalizes URLs, strips www., and builds rdap.org domain URL', () => {
    const res = sanitizeWhoisDomain('  https://www.Example.COM/login?x=1  ');
    assert.equal(res.valid, true);
    if (res.valid) {
      assert.equal(res.domain, 'example.com');
      assert.equal(buildRdapDomainUrl(res.domain), 'https://rdap.org/domain/example.com');
    }
  });

  it('rejects empty or invalid domains', () => {
    assert.equal(sanitizeWhoisDomain('').valid, false);
    assert.equal(sanitizeWhoisDomain('not_a_domain').valid, false);
    assert.equal(sanitizeWhoisDomain(null).valid, false);
  });
});

describe('parseRdapDomainResponse', () => {
  it('parses registrar, events, and marks missing registrant as privacy-protected', () => {
    const parsed = parseRdapDomainResponse(SAMPLE_VERISIGN_RDAP, 'github.com');
    assert.equal(parsed.domain, 'github.com');
    assert.equal(parsed.registrar, 'MarkMonitor Inc.');
    assert.equal(parsed.creationDate, '2007-10-09T18:20:50Z');
    assert.equal(parsed.expirationDate, '2028-10-09T18:20:50Z');
    assert.equal(parsed.lastChangedDate, '2026-09-07T09:22:52Z');
    assert.equal(parsed.registrantOrg, null);
    assert.equal(parsed.isPrivacyProtected, true);
    assert.deepEqual(parsed.nameservers, ['dns1.p08.nsone.net']);
    assert.equal(
      parsed.rdapUrl,
      'https://rdap.verisign.com/com/v1/domain/github.com',
    );
  });

  it('extracts public registrant organization when not redacted', () => {
    const parsed = parseRdapDomainResponse(
      SAMPLE_THICK_RDAP_WITH_ORG,
      'acme-corp.org',
    );
    assert.equal(parsed.registrar, 'Cloudflare, Inc.');
    assert.equal(parsed.registrantOrg, 'Acme Holdings Inc., Security');
    assert.equal(parsed.isPrivacyProtected, false);
  });

  it('detects privacy-proxy registrant organizations as REDACTED / privacy-protected', () => {
    const parsed = parseRdapDomainResponse(
      SAMPLE_PRIVACY_PROXY_RDAP,
      'burner-login.xyz',
    );
    assert.equal(parsed.registrar, 'Namecheap, Inc.');
    assert.equal(parsed.registrantOrg, null);
    assert.equal(parsed.isPrivacyProtected, true);
  });
});

describe('formatDomainAge, formatRdapDate & isNewlyRegisteredDomain', () => {
  const fixedNow = new Date('2026-12-11T00:00:00Z');

  it('computes years, months, days, and newly registered (<6 months) accurately', () => {
    assert.equal(formatRdapDate('2023-12-11T00:00:00Z'), '2023-12-11');
    assert.equal(formatRdapDate(null), 'Unknown');

    assert.equal(
      formatDomainAge('2023-12-11T00:00:00Z', fixedNow),
      '3 years ago',
    );
    assert.equal(
      formatDomainAge('2024-07-11T00:00:00Z', fixedNow),
      '2 years, 5 months ago',
    );
    assert.equal(
      formatDomainAge('2026-08-11T00:00:00Z', fixedNow),
      '4 months ago',
    );
    assert.equal(
      formatDomainAge('2026-12-01T00:00:00Z', fixedNow),
      '10 days ago',
    );

    assert.equal(isNewlyRegisteredDomain('2026-09-01T00:00:00Z', fixedNow), true);
    assert.equal(isNewlyRegisteredDomain('2025-01-01T00:00:00Z', fixedNow), false);
  });
});

describe('runRdapDomainLookup, buildWhoisRiskPrompt & runBackendWhoisLookup', () => {
  it('fetches rdap.org with User-Agent header and parses JSON', async () => {
    let capturedUrl = '';
    let capturedUA = '';

    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      const headers = new Headers(init?.headers);
      capturedUA = headers.get('user-agent') ?? '';
      return new Response(JSON.stringify(SAMPLE_VERISIGN_RDAP), {
        status: 200,
        headers: { 'content-type': 'application/rdap+json' },
      });
    };

    const result = await runRdapDomainLookup({
      domain: 'github.com',
      fetchImpl: mockFetch,
    });

    assert.equal(capturedUrl, 'https://rdap.org/domain/github.com');
    assert.equal(capturedUA, WHOIS_USER_AGENT);
    assert.equal(result.registrar, 'MarkMonitor Inc.');
  });

  it('handles 404 unregistered domains and 504 timeouts gracefully', async () => {
    const notFoundFetch: typeof fetch = async () =>
      new Response(JSON.stringify({ errorCode: 404 }), { status: 404 });

    await assert.rejects(
      () =>
        runRdapDomainLookup({
          domain: 'nonexistent-domain-99999.com',
          fetchImpl: notFoundFetch,
        }),
      (err: unknown) => {
        assert.ok(err instanceof WhoisLookupError);
        assert.equal(err.status, 404);
        assert.equal(err.code, 'DOMAIN_NOT_FOUND');
        return true;
      },
    );

    const abortFetch: typeof fetch = async () => {
      const err = new Error('aborted');
      err.name = 'AbortError';
      throw err;
    };

    await assert.rejects(
      () =>
        runRdapDomainLookup({
          domain: 'example.com',
          timeoutMs: 50,
          fetchImpl: abortFetch,
        }),
      (err: unknown) => {
        assert.ok(err instanceof WhoisLookupError);
        assert.equal(err.status, 504);
        assert.equal(err.code, 'UPSTREAM_TIMEOUT');
        return true;
      },
    );
  });

  it('embeds exact requested LLM risk prompt and POSTs to /api/osint/whois-lookup', async () => {
    const parsed = parseRdapDomainResponse(
      SAMPLE_PRIVACY_PROXY_RDAP,
      'burner-login.xyz',
    );
    const prompt = buildWhoisRiskPrompt(parsed, new Date('2026-12-11T00:00:00Z'));
    assert.ok(prompt.includes(WHOIS_RISK_ANALYSIS_PROMPT));
    assert.ok(prompt.includes('Newly Registered (<6 months): Yes'));
    assert.ok(prompt.includes('Registrant Organization: REDACTED'));

    let capturedPath = '';
    let capturedBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      capturedPath = String(input);
      capturedBody = String(init?.body ?? '');
      return new Response(JSON.stringify(parsed), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };

    const backendRes = await runBackendWhoisLookup({
      domain: 'burner-login.xyz',
      fetchImpl: mockFetch,
    });
    assert.equal(capturedPath, '/api/osint/whois-lookup');
    assert.deepEqual(JSON.parse(capturedBody), { domain: 'burner-login.xyz' });
    assert.equal(backendRes.domain, 'burner-login.xyz');
  });
});

describe('WhoisNode graph wiring', () => {
  it('allows TextNode and SearchNode to connect directly to WhoisNode', () => {
    const textNode = createOsintNode({
      nodeType: 'textNode',
      index: 1,
      existingNodes: [],
    });
    const searchNode = createOsintNode({
      nodeType: 'searchNode',
      index: 2,
      existingNodes: [textNode],
    });
    const whoisNode = createOsintNode({
      nodeType: 'whoisNode',
      index: 3,
      existingNodes: [textNode, searchNode],
    });
    const domainNode = createOsintNode({
      nodeType: 'domainNode',
      index: 4,
      existingNodes: [textNode, searchNode, whoisNode],
    });

    const nodes = [textNode, searchNode, whoisNode, domainNode];

    assert.equal(
      isValidOsintConnection(
        {
          source: textNode.id,
          target: whoisNode.id,
          sourceHandle: HANDLE_IDS.TEXT_OUT,
          targetHandle: HANDLE_IDS.WHOIS_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: searchNode.id,
          target: whoisNode.id,
          sourceHandle: HANDLE_IDS.SEARCH_OUT,
          targetHandle: HANDLE_IDS.WHOIS_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: whoisNode.id,
          target: domainNode.id,
          sourceHandle: HANDLE_IDS.WHOIS_OUT,
          targetHandle: HANDLE_IDS.DOMAIN_IN,
        },
        nodes,
      ),
      true,
    );
  });
});
