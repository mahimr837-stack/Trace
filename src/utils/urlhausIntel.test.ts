import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  createOsintNode,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';
import {
  buildUrlhausEndpoint,
  buildUrlhausFormBody,
  buildUrlhausThreatPrompt,
  parseUrlhausResponse,
  runUrlhausIntel,
  sanitizeUrlhausQuery,
  URLHAUS_HOST_API_ENDPOINT,
  URLHAUS_THREAT_PROMPT,
  URLHAUS_URL_API_ENDPOINT,
  UrlhausIntelError,
} from './urlhausIntel';

describe('urlhausIntel sanitization & request formatting', () => {
  it('sanitizes URL queries and preserves full http/https URLs', () => {
    const withScheme = sanitizeUrlhausQuery(
      '  https://evil.example.com/drop/payload.exe?id=1  ',
      'url',
    );
    assert.deepEqual(withScheme, {
      valid: true,
      query: 'https://evil.example.com/drop/payload.exe?id=1',
      type: 'url',
    });

    const withoutScheme = sanitizeUrlhausQuery(
      'evil.example.com/stage2.bin',
      'url',
    );
    assert.deepEqual(withoutScheme, {
      valid: true,
      query: 'http://evil.example.com/stage2.bin',
      type: 'url',
    });
  });

  it('sanitizes host queries (IPv4, domains, and URLs stripped to hostname)', () => {
    const ipRes = sanitizeUrlhausQuery(' 198.51.100.42 ', 'host');
    assert.deepEqual(ipRes, {
      valid: true,
      query: '198.51.100.42',
      type: 'host',
    });

    const domainFromUrl = sanitizeUrlhausQuery(
      'https://Malware.Example.COM:8443/drop.exe',
      'host',
    );
    assert.deepEqual(domainFromUrl, {
      valid: true,
      query: 'malware.example.com',
      type: 'host',
    });
  });

  it('rejects empty queries, whitespace, invalid hosts, and invalid types', () => {
    assert.equal(sanitizeUrlhausQuery('', 'url').valid, false);
    assert.equal(sanitizeUrlhausQuery('not a host', 'host').valid, false);
    assert.equal(sanitizeUrlhausQuery('localhost', 'host').valid, false);
    assert.equal(sanitizeUrlhausQuery('example.com', 'invalid').valid, false);
  });

  it('builds URLhaus endpoints and application/x-www-form-urlencoded bodies', () => {
    assert.equal(buildUrlhausEndpoint('url'), URLHAUS_URL_API_ENDPOINT);
    assert.equal(buildUrlhausEndpoint('host'), URLHAUS_HOST_API_ENDPOINT);
    assert.equal(
      buildUrlhausFormBody('http://evil.test/a?b=1', 'url'),
      'url=http%3A%2F%2Fevil.test%2Fa%3Fb%3D1',
    );
    assert.equal(
      buildUrlhausFormBody('evil.test', 'host'),
      'host=evil.test',
    );
  });
});

describe('urlhausIntel response parsing', () => {
  it('handles query_status === "no_results" cleanly', () => {
    const parsed = parseUrlhausResponse(
      { query_status: 'no_results' },
      'https://clean.example.com/',
      'url',
    );
    assert.equal(parsed.queryStatus, 'no_results');
    assert.equal(parsed.urlCount, 0);
    assert.equal(parsed.threat, null);
    assert.deepEqual(parsed.tags, []);
    assert.equal(parsed.dateAdded, null);
    assert.equal(parsed.status, 'unknown');
    assert.deepEqual(parsed.entries, []);
  });

  it('parses /v1/url/ "ok" payloads including tags and payload signatures', () => {
    const parsed = parseUrlhausResponse(
      {
        query_status: 'ok',
        id: '991122',
        urlhaus_reference: 'https://urlhaus.abuse.ch/url/991122/',
        url: 'http://bad.example.com/invoice.doc',
        url_status: 'online',
        date_added: '2026-11-02 14:22:10 UTC',
        threat: 'malware_download',
        blacklists: {
          spamhaus_dbl: 'abused_legit_malware',
          surbl: 'listed',
        },
        tags: ['emotet', 'doc', 'Emotet'],
        payloads: [
          {
            signature: 'Heodo',
            file_type: 'doc',
          },
        ],
      },
      'http://bad.example.com/invoice.doc',
      'url',
    );

    assert.equal(parsed.queryStatus, 'ok');
    assert.equal(parsed.urlCount, 1);
    assert.equal(parsed.threat, 'malware_download');
    assert.equal(parsed.status, 'online');
    assert.equal(parsed.dateAdded, '2026-11-02 14:22:10 UTC');
    assert.deepEqual(parsed.tags, ['emotet', 'doc', 'Heodo']);
    assert.equal(parsed.blacklists.surbl, 'listed');
    assert.equal(parsed.entries.length, 1);
    assert.equal(parsed.entries[0]?.id, '991122');
  });

  it('parses /v1/host/ "ok" payloads with string url_count and aggregated tags/status', () => {
    const parsed = parseUrlhausResponse(
      {
        query_status: 'ok',
        urlhaus_reference: 'https://urlhaus.abuse.ch/host/203.0.113.10/',
        host: '203.0.113.10',
        firstseen: '2026-10-01 08:00:00 UTC',
        url_count: '24',
        blacklists: { spamhaus_dbl: 'not listed', surbl: 'listed' },
        urls: [
          {
            id: '101',
            url: 'http://203.0.113.10/a.bin',
            url_status: 'offline',
            date_added: '2026-12-01 10:00:00 UTC',
            threat: 'malware_download',
            tags: ['qakbot', 'dll'],
          },
          {
            id: '102',
            url: 'http://203.0.113.10/b.exe',
            url_status: 'online',
            date_added: '2026-12-02 11:30:00 UTC',
            threat: 'malware_download',
            tags: ['QakBot', 'cobalt_strike'],
          },
        ],
      },
      '203.0.113.10',
      'host',
    );

    assert.equal(parsed.queryStatus, 'ok');
    assert.equal(parsed.urlCount, 24);
    assert.equal(parsed.status, 'online');
    assert.equal(parsed.threat, 'malware_download');
    assert.equal(parsed.dateAdded, '2026-12-01 10:00:00 UTC');
    assert.deepEqual(parsed.tags, ['qakbot', 'dll', 'cobalt_strike']);
    assert.equal(parsed.entries.length, 2);
  });

  it('throws 400 UrlhausIntelError when API returns invalid_url or invalid_host', () => {
    assert.throws(
      () => parseUrlhausResponse({ query_status: 'invalid_url' }, 'bad', 'url'),
      (err: unknown) =>
        err instanceof UrlhausIntelError &&
        err.status === 400 &&
        err.code === 'INVALID_QUERY',
    );
  });
});

describe('runUrlhausIntel network execution & LLM prompt', () => {
  it('posts application/x-www-form-urlencoded payload with optional Auth-Key', async () => {
    let capturedUrl = '';
    let capturedInit: RequestInit | undefined;

    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      capturedInit = init;
      return new Response(
        JSON.stringify({
          query_status: 'ok',
          url: 'http://drop.test/x.exe',
          url_status: 'online',
          threat: 'malware_download',
          date_added: '2026-12-10 09:00:00 UTC',
          tags: ['emotet'],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const result = await runUrlhausIntel({
      query: 'http://drop.test/x.exe',
      type: 'url',
      authKey: 'test-key-123',
      fetchImpl: mockFetch,
    });

    assert.equal(capturedUrl, URLHAUS_URL_API_ENDPOINT);
    assert.equal(capturedInit?.method, 'POST');
    const headers = capturedInit?.headers as Record<string, string>;
    assert.equal(headers['Content-Type'], 'application/x-www-form-urlencoded');
    assert.equal(headers['Auth-Key'], 'test-key-123');
    assert.equal(capturedInit?.body, 'url=http%3A%2F%2Fdrop.test%2Fx.exe');
    assert.equal(result.queryStatus, 'ok');
    assert.deepEqual(result.tags, ['emotet']);
  });

  it('maps HTTP 401 and AbortError timeouts gracefully', async () => {
    await assert.rejects(
      () =>
        runUrlhausIntel({
          query: 'example.com',
          type: 'host',
          fetchImpl: async () =>
            new Response(JSON.stringify({ error: 'Unauthorized' }), {
              status: 401,
            }),
        }),
      (err: unknown) =>
        err instanceof UrlhausIntelError &&
        err.status === 401 &&
        err.code === 'URLHAUS_AUTH_REQUIRED',
    );

    await assert.rejects(
      () =>
        runUrlhausIntel({
          query: 'example.com',
          type: 'host',
          fetchImpl: async () => {
            const abortErr = new Error('aborted');
            abortErr.name = 'AbortError';
            throw abortErr;
          },
        }),
      (err: unknown) =>
        err instanceof UrlhausIntelError &&
        err.status === 504 &&
        err.code === 'URLHAUS_TIMEOUT',
    );
  });

  it('builds the required LLM threat analysis prompt', () => {
    const prompt = buildUrlhausThreatPrompt({
      query: 'http://drop.test/x.exe',
      type: 'url',
      queryStatus: 'ok',
      urlCount: 1,
      threat: 'malware_download',
      tags: ['qakbot'],
      dateAdded: '2026-12-10 09:00:00 UTC',
      status: 'online',
      urlhausReference: 'https://urlhaus.abuse.ch/url/1/',
      blacklists: {},
      entries: [],
    });

    assert.ok(prompt.includes(URLHAUS_THREAT_PROMPT));
    assert.ok(prompt.includes('qakbot'));
    assert.ok(prompt.includes('malware_download'));
  });
});

describe('UrlhausNode graph connections', () => {
  it('allows IpIntelNode, DomainNode, UrlTraceNode, and TextNode to connect to UrlhausNode', () => {
    const ipNode = createOsintNode({ nodeType: 'ipIntelNode', index: 1, existingNodes: [] });
    const domainNode = createOsintNode({ nodeType: 'domainNode', index: 2, existingNodes: [] });
    const urlTraceNode = createOsintNode({ nodeType: 'urlTraceNode', index: 3, existingNodes: [] });
    const textNode = createOsintNode({ nodeType: 'textNode', index: 4, existingNodes: [] });
    const urlhausNode = createOsintNode({ nodeType: 'urlhausNode', index: 5, existingNodes: [] });
    const nodes = [ipNode, domainNode, urlTraceNode, textNode, urlhausNode];

    assert.equal(
      isValidOsintConnection(
        {
          source: ipNode.id,
          sourceHandle: HANDLE_IDS.IP_INTEL_OUT,
          target: urlhausNode.id,
          targetHandle: HANDLE_IDS.URLHAUS_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: domainNode.id,
          sourceHandle: HANDLE_IDS.DOMAIN_OUT,
          target: urlhausNode.id,
          targetHandle: HANDLE_IDS.URLHAUS_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: urlTraceNode.id,
          sourceHandle: HANDLE_IDS.URL_TRACE_OUT,
          target: urlhausNode.id,
          targetHandle: HANDLE_IDS.URLHAUS_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: textNode.id,
          sourceHandle: HANDLE_IDS.TEXT_OUT,
          target: urlhausNode.id,
          targetHandle: HANDLE_IDS.URLHAUS_IN,
        },
        nodes,
      ),
      true,
    );
  });
});
