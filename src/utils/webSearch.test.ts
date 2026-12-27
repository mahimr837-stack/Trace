import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildDuckDuckGoHtmlUrl,
  decodeDuckDuckGoRedirectUrl,
  extractDomainFromSearchUrl,
  parseDuckDuckGoHtml,
  runBackendWebSearch,
  runDuckDuckGoSearch,
  sanitizeWebSearchQuery,
  WEB_SEARCH_USER_AGENT,
  WebSearchError,
} from './webSearch';
import {
  createOsintNode,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';

const SAMPLE_DDG_HTML = `
<!DOCTYPE html>
<html>
<body>
  <div id="links" class="results">
    <div class="result results_links results_links_deep result--ad">
      <div class="links_main links_deep result__body">
        <h2 class="result__title">
          <a rel="nofollow" class="result__a" href="https://duckduckgo.com/y.js?ad_provider=bingv7aa&amp;u3=https%3A%2F%2Fad.example.com">Sponsored Ad Result</a>
        </h2>
        <a class="result__snippet" href="https://duckduckgo.com/y.js?ad_provider=bingv7aa">Buy something now</a>
      </div>
    </div>

    <div class="result results_links results_links_deep web-result ">
      <div class="links_main links_deep result__body">
        <h2 class="result__title">
          <a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fwww.bellingcat.com%2Fresources%2F&amp;rut=abc123">
            Bellingcat &amp; <b>OSINT</b> Resources
          </a>
        </h2>
        <div class="result__extras">
          <a class="result__url" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fwww.bellingcat.com%2Fresources%2F">www.bellingcat.com/resources/</a>
        </div>
        <a class="result__snippet" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fwww.bellingcat.com%2Fresources%2F">
          Open-source investigation guides &mdash; geolocation, verification, and <b>toolkit</b> notes.
        </a>
      </div>
    </div>

    <div class="result results_links results_links_deep web-result ">
      <div class="links_main links_deep result__body">
        <h2 class="result__title">
          <a href="/l/?kh=-1&amp;uddg=https%3A%2F%2Fintel.example.org%2Freport%3Fid%3D42%26lang%3Den" class="result__a" rel="nofollow">
            Threat Intel &#39;Report&#39; #42
          </a>
        </h2>
        <div class="result__snippet">Detailed infrastructure breakdown for &quot;Operation Atlas&quot;.</div>
      </div>
    </div>

    <div class="result results_links results_links_deep web-result ">
      <div class="links_main links_deep result__body">
        <h2 class="result__title">
          <a class="result__a" href="https://docs.example.net/direct-link">Direct Link Title</a>
        </h2>
        <span class="result__snippet">Direct URL without redirect wrapper.</span>
      </div>
    </div>
  </div>
</body>
</html>
`;

describe('sanitizeWebSearchQuery & buildDuckDuckGoHtmlUrl', () => {
  it('trims valid queries and builds encoded DuckDuckGo HTML URL', () => {
    const res = sanitizeWebSearchQuery('  site:example.com "osint"  ');
    assert.equal(res.valid, true);
    if (res.valid) {
      assert.equal(res.query, 'site:example.com "osint"');
      assert.equal(
        buildDuckDuckGoHtmlUrl(res.query),
        'https://html.duckduckgo.com/html/?q=site%3Aexample.com%20%22osint%22',
      );
    }
  });

  it('rejects empty, non-string, and overly long queries', () => {
    assert.equal(sanitizeWebSearchQuery('').valid, false);
    assert.equal(sanitizeWebSearchQuery('   ').valid, false);
    assert.equal(sanitizeWebSearchQuery(null).valid, false);
    assert.equal(sanitizeWebSearchQuery('a'.repeat(301)).valid, false);
  });
});

describe('decodeDuckDuckGoRedirectUrl', () => {
  it('decodes protocol-relative, root-relative, and absolute /l/?uddg= redirects', () => {
    assert.equal(
      decodeDuckDuckGoRedirectUrl(
        '//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fpath%3Fa%3D1&amp;rut=xyz',
      ),
      'https://example.com/path?a=1',
    );
    assert.equal(
      decodeDuckDuckGoRedirectUrl(
        '/l/?kh=-1&uddg=https%3A%2F%2Fsub.domain.org%2Fdocs',
      ),
      'https://sub.domain.org/docs',
    );
    assert.equal(
      decodeDuckDuckGoRedirectUrl(
        'https://duckduckgo.com/l/?uddg=http%3A%2F%2Flegacy.test%2Findex.html',
      ),
      'http://legacy.test/index.html',
    );
  });

  it('rejects ad redirects, javascript links, and internal DuckDuckGo links', () => {
    assert.equal(
      decodeDuckDuckGoRedirectUrl('https://duckduckgo.com/y.js?ad_provider=bing'),
      null,
    );
    assert.equal(
      decodeDuckDuckGoRedirectUrl('/l/?uddg=javascript%3Aalert(1)'),
      null,
    );
    assert.equal(
      decodeDuckDuckGoRedirectUrl('https://duckduckgo.com/html/?q=test'),
      null,
    );
  });
});

describe('parseDuckDuckGoHtml', () => {
  it('extracts organic title, decoded URL, and snippet while skipping ads', () => {
    const results = parseDuckDuckGoHtml(SAMPLE_DDG_HTML);
    assert.equal(results.length, 3);

    assert.deepEqual(results[0], {
      title: 'Bellingcat & OSINT Resources',
      url: 'https://www.bellingcat.com/resources/',
      snippet:
        'Open-source investigation guides — geolocation, verification, and toolkit notes.',
    });

    assert.deepEqual(results[1], {
      title: "Threat Intel 'Report' #42",
      url: 'https://intel.example.org/report?id=42&lang=en',
      snippet: 'Detailed infrastructure breakdown for "Operation Atlas".',
    });

    assert.deepEqual(results[2], {
      title: 'Direct Link Title',
      url: 'https://docs.example.net/direct-link',
      snippet: 'Direct URL without redirect wrapper.',
    });
  });

  it('caps output to top 10 deduplicated results', () => {
    const blocks = Array.from({ length: 14 }, (_, idx) => {
      const target = idx === 1 ? 'https://site-0.example.com/' : `https://site-${idx}.example.com/`;
      const encoded = encodeURIComponent(target);
      return `
        <div class="result web-result">
          <h2 class="result__title">
            <a class="result__a" href="//duckduckgo.com/l/?uddg=${encoded}">Result ${idx}</a>
          </h2>
          <a class="result__snippet" href="//duckduckgo.com/l/?uddg=${encoded}">Snippet ${idx}</a>
        </div>
      `;
    }).join('\n');

    const results = parseDuckDuckGoHtml(blocks);
    assert.equal(results.length, 10);
    assert.equal(results[0].url, 'https://site-0.example.com/');
    assert.equal(results[1].url, 'https://site-2.example.com/');
    assert.equal(results[9].url, 'https://site-10.example.com/');
  });

  it('returns empty array gracefully for empty or non-result HTML', () => {
    assert.deepEqual(parseDuckDuckGoHtml(''), []);
    assert.deepEqual(
      parseDuckDuckGoHtml('<html><body><div class="no-results">No results.</div></body></html>'),
      [],
    );
  });
});

describe('extractDomainFromSearchUrl', () => {
  it('normalizes hostnames by stripping www. prefix', () => {
    assert.equal(
      extractDomainFromSearchUrl('https://www.bellingcat.com/resources/'),
      'bellingcat.com',
    );
    assert.equal(
      extractDomainFromSearchUrl('https://intel.example.org:8443/report'),
      'intel.example.org',
    );
    assert.equal(extractDomainFromSearchUrl('not-a-url'), null);
  });
});

describe('runDuckDuckGoSearch & runBackendWebSearch', () => {
  it('sends standard browser User-Agent and returns parsed results', async () => {
    let capturedUrl = '';
    let capturedUA = '';

    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      const headers = new Headers(init?.headers);
      capturedUA = headers.get('user-agent') ?? '';
      return new Response(SAMPLE_DDG_HTML, {
        status: 200,
        headers: { 'content-type': 'text/html; charset=utf-8' },
      });
    };

    const results = await runDuckDuckGoSearch({
      query: 'bellingcat osint',
      fetchImpl: mockFetch,
    });

    assert.equal(
      capturedUrl,
      'https://html.duckduckgo.com/html/?q=bellingcat%20osint',
    );
    assert.equal(capturedUA, WEB_SEARCH_USER_AGENT);
    assert.equal(results.length, 3);
    assert.equal(results[0].url, 'https://www.bellingcat.com/resources/');
  });

  it('throws 504 UPSTREAM_TIMEOUT when DuckDuckGo request aborts', async () => {
    const abortingFetch: typeof fetch = async () => {
      const err = new Error('The operation was aborted');
      err.name = 'AbortError';
      throw err;
    };

    await assert.rejects(
      () =>
        runDuckDuckGoSearch({
          query: 'timeout test',
          timeoutMs: 50,
          fetchImpl: abortingFetch,
        }),
      (err: unknown) => {
        assert.ok(err instanceof WebSearchError);
        assert.equal(err.status, 504);
        assert.equal(err.code, 'UPSTREAM_TIMEOUT');
        return true;
      },
    );
  });

  it('throws 503 SEARCH_BLOCKED on HTTP 202, 403, or CAPTCHA HTML body', async () => {
    for (const status of [202, 403]) {
      await assert.rejects(
        () =>
          runDuckDuckGoSearch({
            query: 'blocked test',
            fetchImpl: async () => new Response('<html>challenge</html>', { status }),
          }),
        (err: unknown) =>
          err instanceof WebSearchError &&
          err.status === 503 &&
          err.code === 'SEARCH_BLOCKED',
      );
    }

    await assert.rejects(
      () =>
        runDuckDuckGoSearch({
          query: 'captcha test',
          fetchImpl: async () =>
            new Response(
              '<html><body>Unfortunately, bots use DuckDuckGo too. Complete the CAPTCHA.</body></html>',
              { status: 200 },
            ),
        }),
      (err: unknown) =>
        err instanceof WebSearchError &&
        err.status === 503 &&
        err.code === 'SEARCH_BLOCKED',
    );
  });

  it('POSTs { query } to /api/osint/search via runBackendWebSearch', async () => {
    let capturedMethod = '';
    let capturedPath = '';
    let capturedBody = '';

    const mockFetch: typeof fetch = async (input, init) => {
      capturedPath = String(input);
      capturedMethod = init?.method ?? '';
      capturedBody = String(init?.body ?? '');
      return new Response(
        JSON.stringify([
          {
            title: 'Example',
            url: 'https://example.com/',
            snippet: 'Example snippet',
          },
        ]),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    };

    const results = await runBackendWebSearch({
      query: 'example query',
      fetchImpl: mockFetch,
    });

    assert.equal(capturedPath, '/api/osint/search');
    assert.equal(capturedMethod, 'POST');
    assert.deepEqual(JSON.parse(capturedBody), { query: 'example query' });
    assert.equal(results.length, 1);
    assert.equal(results[0].url, 'https://example.com/');
  });
});

describe('SearchNode graph wiring (SEARCH_OUT)', () => {
  it('allows SEARCH_OUT to connect to DomainNode, WebNode, and ArchiveNode only', () => {
    const searchNode = createOsintNode({
      nodeType: 'searchNode',
      index: 1,
      existingNodes: [],
    });
    const domainNode = createOsintNode({
      nodeType: 'domainNode',
      index: 2,
      existingNodes: [searchNode],
    });
    const webNode = createOsintNode({
      nodeType: 'webNode',
      index: 3,
      existingNodes: [searchNode, domainNode],
    });
    const archiveNode = createOsintNode({
      nodeType: 'archiveNode',
      index: 4,
      existingNodes: [searchNode, domainNode, webNode],
    });
    const phoneNode = createOsintNode({
      nodeType: 'phoneNode',
      index: 5,
      existingNodes: [searchNode, domainNode, webNode, archiveNode],
    });

    const nodes = [searchNode, domainNode, webNode, archiveNode, phoneNode];

    assert.equal(
      isValidOsintConnection(
        {
          source: searchNode.id,
          target: domainNode.id,
          sourceHandle: HANDLE_IDS.SEARCH_OUT,
          targetHandle: HANDLE_IDS.DOMAIN_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: searchNode.id,
          target: webNode.id,
          sourceHandle: HANDLE_IDS.SEARCH_OUT,
          targetHandle: HANDLE_IDS.WEB_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: searchNode.id,
          target: archiveNode.id,
          sourceHandle: HANDLE_IDS.SEARCH_OUT,
          targetHandle: HANDLE_IDS.ARCHIVE_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: searchNode.id,
          target: phoneNode.id,
          sourceHandle: HANDLE_IDS.SEARCH_OUT,
          targetHandle: HANDLE_IDS.PHONE_IN,
        },
        nodes,
      ),
      false,
    );
  });
});
