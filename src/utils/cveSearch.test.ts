import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildCveRiskPrompt,
  buildNvdCveSearchUrl,
  buildNvdDetailUrl,
  CVE_ANALYSIS_PROMPT,
  CVE_USER_AGENT,
  CveSearchError,
  parseNvdCveResponse,
  runBackendCveSearch,
  runNvdCveSearch,
  sanitizeCveQuery,
} from './cveSearch';
import {
  createOsintNode,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';

const SAMPLE_NVD_RESPONSE = {
  resultsPerPage: 10,
  totalResults: 3,
  vulnerabilities: [
    {
      cve: {
        id: 'CVE-2021-41773',
        published: '2021-10-05T09:15:07.593',
        descriptions: [
          {
            lang: 'es',
            value: 'Descripcion en espanol.',
          },
          {
            lang: 'en',
            value:
              'A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49.',
          },
        ],
        metrics: {
          cvssMetricV31: [
            {
              cvssData: {
                baseScore: 7.5,
                baseSeverity: 'HIGH',
              },
            },
          ],
        },
      },
    },
    {
      cve: {
        id: 'CVE-2021-42013',
        published: '2021-10-07T16:15:08.120',
        descriptions: [
          {
            lang: 'en',
            value:
              'Fix for path traversal in Apache HTTP Server 2.4.49 was insufficient and could allow RCE.',
          },
        ],
        metrics: {
          cvssMetricV31: [
            {
              cvssData: {
                baseScore: 9.8,
                baseSeverity: 'CRITICAL',
              },
            },
          ],
        },
      },
    },
    {
      cve: {
        id: 'CVE-2019-99999',
        published: '2019-03-01T00:00:00.000',
        descriptions: [{ lang: 'en', value: 'Legacy CVSS v2 only vulnerability.' }],
        metrics: {
          cvssMetricV2: [
            {
              baseSeverity: 'MEDIUM',
              cvssData: { baseScore: 5.0 },
            },
          ],
        },
      },
    },
  ],
};

describe('sanitizeCveQuery & NVD URL builders', () => {
  it('trims valid queries and builds exact NIST NVD v2.0 URLs', () => {
    const res = sanitizeCveQuery('  Apache 2.4.49  ');
    assert.equal(res.valid, true);
    if (res.valid) {
      assert.equal(res.query, 'Apache 2.4.49');
      assert.equal(
        buildNvdCveSearchUrl(res.query, 10),
        'https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Apache%202.4.49&resultsPerPage=10',
      );
    }

    assert.equal(
      buildNvdDetailUrl('CVE-2021-41773'),
      'https://nvd.nist.gov/vuln/detail/CVE-2021-41773',
    );
  });

  it('rejects empty, newline, or overly long queries', () => {
    assert.equal(sanitizeCveQuery('').valid, false);
    assert.equal(sanitizeCveQuery('   ').valid, false);
    assert.equal(sanitizeCveQuery('a\nb').valid, false);
    assert.equal(sanitizeCveQuery('a'.repeat(201)).valid, false);
  });
});

describe('parseNvdCveResponse', () => {
  it('extracts CVE ID, English description, CVSS score/severity (v3.1 + v2 fallback), and NVD URL', () => {
    const parsed = parseNvdCveResponse(SAMPLE_NVD_RESPONSE);
    assert.equal(parsed.length, 3);

    assert.deepEqual(parsed[0], {
      id: 'CVE-2021-41773',
      description:
        'A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49.',
      baseScore: 7.5,
      baseSeverity: 'HIGH',
      published: '2021-10-05',
      nvdUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2021-41773',
    });

    assert.equal(parsed[1].id, 'CVE-2021-42013');
    assert.equal(parsed[1].baseScore, 9.8);
    assert.equal(parsed[1].baseSeverity, 'CRITICAL');

    assert.equal(parsed[2].id, 'CVE-2019-99999');
    assert.equal(parsed[2].baseScore, 5.0);
    assert.equal(parsed[2].baseSeverity, 'MEDIUM');
  });

  it('returns empty array gracefully for empty or malformed payloads', () => {
    assert.deepEqual(parseNvdCveResponse({ vulnerabilities: [] }), []);
    assert.deepEqual(parseNvdCveResponse(null), []);
  });
});

describe('runNvdCveSearch, buildCveRiskPrompt & runBackendCveSearch', () => {
  it('sends User-Agent header and parses NVD JSON response', async () => {
    let capturedUrl = '';
    let capturedUA = '';

    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      const headers = new Headers(init?.headers);
      capturedUA = headers.get('user-agent') ?? '';
      return new Response(JSON.stringify(SAMPLE_NVD_RESPONSE), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };

    const res = await runNvdCveSearch({
      query: 'Apache 2.4.49',
      fetchImpl: mockFetch,
    });

    assert.equal(
      capturedUrl,
      'https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Apache%202.4.49&resultsPerPage=10',
    );
    assert.equal(capturedUA, CVE_USER_AGENT);
    assert.equal(res.length, 3);
  });

  it('handles HTTP 403/429 rate limits and 504 timeouts gracefully', async () => {
    const rateLimitedFetch: typeof fetch = async () =>
      new Response('Forbidden', { status: 403 });

    await assert.rejects(
      () =>
        runNvdCveSearch({
          query: 'nginx 1.18',
          fetchImpl: rateLimitedFetch,
        }),
      (err: unknown) => {
        assert.ok(err instanceof CveSearchError);
        assert.equal(err.status, 429);
        assert.equal(err.code, 'NVD_RATE_LIMITED');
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
        runNvdCveSearch({
          query: 'nginx 1.18',
          timeoutMs: 50,
          fetchImpl: abortFetch,
        }),
      (err: unknown) => {
        assert.ok(err instanceof CveSearchError);
        assert.equal(err.status, 504);
        assert.equal(err.code, 'UPSTREAM_TIMEOUT');
        return true;
      },
    );
  });

  it('builds exact LLM prompt with top 5 CVEs and POSTs { query } to /api/osint/cve-search', async () => {
    const sixCves = Array.from({ length: 6 }, (_, idx) => ({
      id: `CVE-2024-000${idx + 1}`,
      description: `Vuln description #${idx + 1}`,
      baseScore: 9.0 - idx * 0.5,
      baseSeverity: 'HIGH' as const,
      nvdUrl: `https://nvd.nist.gov/vuln/detail/CVE-2024-000${idx + 1}`,
    }));

    const prompt = buildCveRiskPrompt({ query: 'Apache 2.4.49', cves: sixCves });
    assert.ok(prompt.includes(CVE_ANALYSIS_PROMPT));
    assert.ok(prompt.includes('CVE-2024-0001'));
    assert.ok(prompt.includes('CVE-2024-0005'));
    assert.equal(prompt.includes('CVE-2024-0006'), false);

    let capturedPath = '';
    let capturedBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      capturedPath = String(input);
      capturedBody = String(init?.body ?? '');
      return new Response(JSON.stringify(sixCves.slice(0, 2)), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };

    const backendRes = await runBackendCveSearch({
      query: 'Apache 2.4.49',
      fetchImpl: mockFetch,
    });
    assert.equal(capturedPath, '/api/osint/cve-search');
    assert.deepEqual(JSON.parse(capturedBody), { query: 'Apache 2.4.49' });
    assert.equal(backendRes.length, 2);
  });
});

describe('CveNode graph wiring', () => {
  it('allows WebNode and ShodanNode to connect directly to CveNode', () => {
    const webNode = createOsintNode({
      nodeType: 'webNode',
      index: 1,
      existingNodes: [],
    });
    const shodanNode = createOsintNode({
      nodeType: 'shodanNode',
      index: 2,
      existingNodes: [webNode],
    });
    const cveNode = createOsintNode({
      nodeType: 'cveNode',
      index: 3,
      existingNodes: [webNode, shodanNode],
    });
    const reportNode = createOsintNode({
      nodeType: 'reportNode',
      index: 4,
      existingNodes: [webNode, shodanNode, cveNode],
    });

    const nodes = [webNode, shodanNode, cveNode, reportNode];

    assert.equal(
      isValidOsintConnection(
        {
          source: webNode.id,
          target: cveNode.id,
          sourceHandle: HANDLE_IDS.WEB_OUT,
          targetHandle: HANDLE_IDS.CVE_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: shodanNode.id,
          target: cveNode.id,
          sourceHandle: HANDLE_IDS.SHODAN_OUT,
          targetHandle: HANDLE_IDS.CVE_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: cveNode.id,
          target: reportNode.id,
          sourceHandle: HANDLE_IDS.CVE_OUT,
          targetHandle: HANDLE_IDS.REPORT_IN,
        },
        nodes,
      ),
      true,
    );
  });
});
