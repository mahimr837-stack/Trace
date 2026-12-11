import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  createOsintNode,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';
import {
  buildVtHistoryPrompt,
  buildVtTargetUrls,
  formatVtResolutionLine,
  formatVtStatsSummary,
  formatVtUnixDate,
  parseVtResolutionsResponse,
  parseVtTargetResponse,
  runVtReputationLookup,
  sanitizeVtTarget,
  VT_HISTORY_ANALYSIS_PROMPT,
  VtReputationError,
} from './vtReputation';

describe('vtReputation sanitization & URL construction', () => {
  it('sanitizes domain and IP targets cleanly', () => {
    assert.deepEqual(
      sanitizeVtTarget(' https://Sub.Example.COM:443/path?a=1 ', 'domain'),
      { valid: true, target: 'sub.example.com', type: 'domain' },
    );
    assert.deepEqual(sanitizeVtTarget(' 8.8.8.8 ', 'ip'), {
      valid: true,
      target: '8.8.8.8',
      type: 'ip',
    });
  });

  it('rejects invalid types, empty values, invalid IPs, and invalid domains', () => {
    assert.equal(sanitizeVtTarget('', 'domain').valid, false);
    assert.equal(sanitizeVtTarget('not-an-ip', 'ip').valid, false);
    assert.equal(sanitizeVtTarget('localhost', 'domain').valid, false);
    assert.equal(sanitizeVtTarget('example.com', 'url').valid, false);
  });

  it('builds VirusTotal v3 detail, resolutions, and web URLs', () => {
    const domUrls = buildVtTargetUrls('example.com', 'domain');
    assert.equal(
      domUrls.detailUrl,
      'https://www.virustotal.com/api/v3/domains/example.com',
    );
    assert.equal(
      domUrls.resolutionsUrl,
      'https://www.virustotal.com/api/v3/domains/example.com/resolutions?limit=10',
    );

    const ipUrls = buildVtTargetUrls('1.2.3.4', 'ip');
    assert.equal(
      ipUrls.detailUrl,
      'https://www.virustotal.com/api/v3/ip_addresses/1.2.3.4',
    );
    assert.equal(
      ipUrls.resolutionsUrl,
      'https://www.virustotal.com/api/v3/ip_addresses/1.2.3.4/resolutions?limit=10',
    );
  });
});

describe('vtReputation JSON parsing', () => {
  it('parses VirusTotal domain/IP detail JSON including reputation, stats, and as_owner', () => {
    const parsed = parseVtTargetResponse(
      {
        data: {
          id: '1.2.3.4',
          type: 'ip_address',
          attributes: {
            reputation: -18,
            as_owner: 'Bulletproof Hosting LLC',
            asn: 64512,
            country: 'NL',
            last_analysis_stats: {
              malicious: 5,
              suspicious: 2,
              harmless: 60,
              undetected: 18,
              timeout: 1,
            },
          },
        },
      },
      '1.2.3.4',
      'ip',
    );

    assert.equal(parsed.reputation, -18);
    assert.equal(parsed.asOwner, 'Bulletproof Hosting LLC');
    assert.equal(parsed.asn, 64512);
    assert.equal(parsed.country, 'NL');
    assert.deepEqual(parsed.lastAnalysisStats, {
      malicious: 5,
      suspicious: 2,
      harmless: 60,
      undetected: 18,
      timeout: 1,
    });
    assert.equal(
      formatVtStatsSummary(parsed.lastAnalysisStats),
      '5 Malicious, 2 Suspicious, 60 Clean',
    );
  });

  it('parses passive DNS resolutions capped to 10 and formats resolution lines', () => {
    const rawItems = Array.from({ length: 12 }, (_, idx) => ({
      id: `res-${idx}`,
      type: 'resolution',
      attributes: {
        date: 1696118400 + idx * 86400, // 2023-10-01 + idx days
        ip_address: `1.2.3.${idx + 1}`,
        host_name: `c2-${idx}.example.com`,
        resolver: 'VirusTotal',
      },
    }));

    const parsed = parseVtResolutionsResponse({ data: rawItems });
    assert.equal(parsed.length, 10);
    assert.equal(parsed[0]?.ipAddress, '1.2.3.1');
    assert.equal(parsed[0]?.formattedDate, '2023-10-01');
    assert.equal(
      formatVtResolutionLine(parsed[0]!, 'domain'),
      'Resolved to 1.2.3.1 on 2023-10-01',
    );
    assert.equal(
      formatVtResolutionLine(parsed[0]!, 'ip'),
      'Resolved c2-0.example.com on 2023-10-01',
    );
    assert.equal(formatVtUnixDate(1696118400), '2023-10-01');
  });
});

describe('runVtReputationLookup & LLM prompt', () => {
  it('sends x-apikey header to detail and resolutions endpoints and combines results', async () => {
    const calledUrls: string[] = [];
    const seenKeys: string[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      calledUrls.push(url);
      const headers = (init?.headers ?? {}) as Record<string, string>;
      seenKeys.push(headers['x-apikey'] ?? '');

      if (url.endsWith('/resolutions?limit=10')) {
        return new Response(
          JSON.stringify({
            data: [
              {
                attributes: {
                  date: 1696118400,
                  ip_address: '198.51.100.7',
                  host_name: 'evil.example.com',
                },
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }

      return new Response(
        JSON.stringify({
          data: {
            attributes: {
              reputation: -9,
              last_analysis_stats: {
                malicious: 4,
                suspicious: 1,
                harmless: 65,
                undetected: 12,
              },
            },
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const result = await runVtReputationLookup({
      target: 'evil.example.com',
      type: 'domain',
      apiKey: 'vt-secret-key',
      fetchImpl: mockFetch,
    });

    assert.equal(calledUrls.length, 2);
    assert.deepEqual(seenKeys, ['vt-secret-key', 'vt-secret-key']);
    assert.equal(result.reputation, -9);
    assert.equal(result.lastAnalysisStats.malicious, 4);
    assert.equal(result.resolutions.length, 1);
    assert.equal(result.resolutions[0]?.ipAddress, '198.51.100.7');
  });

  it('handles missing key (400), unknown target (404), rate limit (429), and timeout (504)', async () => {
    await assert.rejects(
      () =>
        runVtReputationLookup({
          target: 'example.com',
          type: 'domain',
          apiKey: '',
        }),
      (err: unknown) =>
        err instanceof VtReputationError &&
        err.status === 400 &&
        err.code === 'MISSING_VT_API_KEY',
    );

    await assert.rejects(
      () =>
        runVtReputationLookup({
          target: 'unknown.example.com',
          type: 'domain',
          apiKey: 'vt-key',
          fetchImpl: async () => new Response('{}', { status: 404 }),
        }),
      (err: unknown) =>
        err instanceof VtReputationError &&
        err.status === 404 &&
        err.code === 'VT_NOT_FOUND',
    );

    await assert.rejects(
      () =>
        runVtReputationLookup({
          target: 'example.com',
          type: 'domain',
          apiKey: 'vt-key',
          fetchImpl: async () => new Response('{}', { status: 429 }),
        }),
      (err: unknown) =>
        err instanceof VtReputationError &&
        err.status === 429 &&
        err.code === 'VT_RATE_LIMITED',
    );

    await assert.rejects(
      () =>
        runVtReputationLookup({
          target: 'example.com',
          type: 'domain',
          apiKey: 'vt-key',
          fetchImpl: async () => {
            const abortErr = new Error('aborted');
            abortErr.name = 'AbortError';
            throw abortErr;
          },
        }),
      (err: unknown) =>
        err instanceof VtReputationError &&
        err.status === 504 &&
        err.code === 'VT_TIMEOUT',
    );
  });

  it('embeds the exact required LLM historical infrastructure prompt', () => {
    const prompt = buildVtHistoryPrompt({
      target: 'evil.example.com',
      type: 'domain',
      reputation: -15,
      lastAnalysisStats: {
        malicious: 6,
        suspicious: 1,
        harmless: 58,
        undetected: 14,
        timeout: 0,
      },
      asOwner: null,
      asn: null,
      country: null,
      resolutions: [
        {
          ipAddress: '1.2.3.4',
          hostName: 'evil.example.com',
          date: 1696118400,
          formattedDate: '2023-10-01',
          resolver: 'VirusTotal',
        },
      ],
      vtWebUrl: 'https://www.virustotal.com/gui/domain/evil.example.com',
    });

    assert.ok(prompt.includes(VT_HISTORY_ANALYSIS_PROMPT));
    assert.ok(prompt.includes('1.2.3.4'));
    assert.ok(prompt.includes('2023-10-01'));
  });
});

describe('VtRepNode graph connections', () => {
  it('allows DomainNode, IpIntelNode, UrlTraceNode, and TextNode to connect to VtRepNode', () => {
    const domainNode = createOsintNode({ nodeType: 'domainNode', index: 1, existingNodes: [] });
    const ipNode = createOsintNode({ nodeType: 'ipIntelNode', index: 2, existingNodes: [] });
    const urlTraceNode = createOsintNode({ nodeType: 'urlTraceNode', index: 3, existingNodes: [] });
    const textNode = createOsintNode({ nodeType: 'textNode', index: 4, existingNodes: [] });
    const vtNode = createOsintNode({ nodeType: 'vtRepNode', index: 5, existingNodes: [] });
    const nodes = [domainNode, ipNode, urlTraceNode, textNode, vtNode];

    assert.equal(
      isValidOsintConnection(
        {
          source: domainNode.id,
          sourceHandle: HANDLE_IDS.DOMAIN_OUT,
          target: vtNode.id,
          targetHandle: HANDLE_IDS.VT_REP_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: ipNode.id,
          sourceHandle: HANDLE_IDS.IP_INTEL_OUT,
          target: vtNode.id,
          targetHandle: HANDLE_IDS.VT_REP_IN,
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
          target: vtNode.id,
          targetHandle: HANDLE_IDS.VT_REP_IN,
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
          target: vtNode.id,
          targetHandle: HANDLE_IDS.VT_REP_IN,
        },
        nodes,
      ),
      true,
    );
  });
});
