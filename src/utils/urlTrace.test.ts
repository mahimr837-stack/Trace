import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildUrlTraceContextPrompt,
  extractTrackingParams,
  resolveRedirectLocation,
  runBackendUrlTrace,
  sanitizeTraceUrl,
  traceUrlRedirects,
  URL_TRACE_OPSEC_PROMPT,
  UrlTraceError,
} from './urlTrace';
import {
  createOsintNode,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';

describe('sanitizeTraceUrl & SSRF protection', () => {
  it('accepts valid public http/https URLs and rejects missing scheme or private targets', () => {
    const ok = sanitizeTraceUrl('https://short.example.com/abc123');
    assert.equal(ok.valid, true);
    if (ok.valid) {
      assert.equal(ok.url, 'https://short.example.com/abc123');
      assert.equal(ok.hostname, 'short.example.com');
    }

    assert.equal(sanitizeTraceUrl('example.com/no-scheme').valid, false);
    assert.equal(sanitizeTraceUrl('ftp://example.com/file').valid, false);
    assert.equal(sanitizeTraceUrl('http://localhost/admin').valid, false);
    assert.equal(sanitizeTraceUrl('http://127.0.0.1:8080/').valid, false);
    assert.equal(sanitizeTraceUrl('http://169.254.169.254/latest/meta-data/').valid, false);
    assert.equal(sanitizeTraceUrl('http://10.0.0.1/internal').valid, false);
    assert.equal(sanitizeTraceUrl('http://192.168.0.1/router').valid, false);
    assert.equal(sanitizeTraceUrl('http://[::1]/loopback').valid, false);
    assert.equal(sanitizeTraceUrl('https://user:pass@example.com/').valid, false);
  });
});

describe('resolveRedirectLocation & extractTrackingParams', () => {
  it('resolves relative, protocol-relative, and absolute Location headers while blocking SSRF pivots', () => {
    const rel = resolveRedirectLocation('https://short.example.com/a/b', '/next?x=1');
    assert.equal(rel.valid, true);
    if (rel.valid) {
      assert.equal(rel.url, 'https://short.example.com/next?x=1');
    }

    const protoRel = resolveRedirectLocation(
      'https://short.example.com/a',
      '//dest.example.org/landing',
    );
    assert.equal(protoRel.valid, true);
    if (protoRel.valid) {
      assert.equal(protoRel.url, 'https://dest.example.org/landing');
    }

    const ssrf = resolveRedirectLocation(
      'https://short.example.com/a',
      'http://127.0.0.1/internal',
    );
    assert.equal(ssrf.valid, false);
  });

  it('extracts utm_*, fbclid, and gclid parameters while ignoring unrelated query params', () => {
    const params = extractTrackingParams(
      'https://shop.example.org/deal?id=99&utm_source=facebook&utm_medium=cpc&fbclid=IwAR123abc&gclid=Cj0KCQ&page=2',
    );
    assert.deepEqual(params, {
      utm_source: 'facebook',
      utm_medium: 'cpc',
      fbclid: 'IwAR123abc',
      gclid: 'Cj0KCQ',
    });
  });
});

describe('traceUrlRedirects', () => {
  it('traces multi-hop redirects manually and extracts tracking parameters from final destination', async () => {
    const redirectModes: Array<RequestRedirect | undefined> = [];
    const responses: Record<string, Response> = {
      'https://short.example.com/go': new Response(null, {
        status: 301,
        headers: { location: '/bounce' },
      }),
      'https://short.example.com/bounce': new Response(null, {
        status: 302,
        headers: {
          location:
            'https://landing.example.org/promo?utm_source=newsletter&utm_medium=email&fbclid=abc123',
        },
      }),
      'https://landing.example.org/promo?utm_source=newsletter&utm_medium=email&fbclid=abc123':
        new Response('<html>OK</html>', { status: 200 }),
    };

    const mockFetch: typeof fetch = async (input, init) => {
      redirectModes.push(init?.redirect);
      const url = String(input);
      const res = responses[url];
      if (!res) throw new Error(`Unexpected fetch URL: ${url}`);
      return res;
    };

    const result = await traceUrlRedirects({
      url: 'https://short.example.com/go',
      fetchImpl: mockFetch,
    });

    assert.ok(redirectModes.every((mode) => mode === 'manual'));
    assert.equal(result.originalUrl, 'https://short.example.com/go');
    assert.equal(result.hops.length, 3);
    assert.equal(result.hops[0].statusCode, 301);
    assert.equal(result.hops[1].url, 'https://short.example.com/bounce');
    assert.equal(result.hops[1].statusCode, 302);
    assert.equal(result.hops[2].statusCode, 200);
    assert.equal(
      result.finalUrl,
      'https://landing.example.org/promo?utm_source=newsletter&utm_medium=email&fbclid=abc123',
    );
    assert.deepEqual(result.trackingParams, {
      utm_source: 'newsletter',
      utm_medium: 'email',
      fbclid: 'abc123',
    });
  });

  it('caps redirect chains at maxHops (10) and detects redirect loops', async () => {
    let step = 0;
    const endlessFetch: typeof fetch = async () => {
      step += 1;
      return new Response(null, {
        status: 302,
        headers: { location: `https://hop.example.com/step-${step}` },
      });
    };

    const capped = await traceUrlRedirects({
      url: 'https://hop.example.com/step-0',
      maxHops: 10,
      fetchImpl: endlessFetch,
    });
    assert.equal(capped.hops.length, 10);
    assert.equal(capped.truncated, true);

    const loopFetch: typeof fetch = async (input) => {
      const url = String(input);
      const target =
        url === 'https://loop.example.com/a'
          ? 'https://loop.example.com/b'
          : 'https://loop.example.com/a';
      return new Response(null, { status: 302, headers: { location: target } });
    };

    const looped = await traceUrlRedirects({
      url: 'https://loop.example.com/a',
      fetchImpl: loopFetch,
    });
    assert.equal(looped.hops.length, 2);
    assert.match(looped.errorNote ?? '', /loop/i);
  });

  it('blocks DNS rebinding SSRF and handles timeouts & dead links gracefully', async () => {
    await assert.rejects(
      () =>
        traceUrlRedirects({
          url: 'https://rebind.example.com/test',
          dnsLookup: async () => [{ address: '10.0.0.5', family: 4 }],
          fetchImpl: async () => new Response('should not reach'),
        }),
      (err: unknown) => {
        assert.ok(err instanceof UrlTraceError);
        assert.equal(err.status, 400);
        assert.equal(err.code, 'SSRF_BLOCKED');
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
        traceUrlRedirects({
          url: 'https://slow.example.com/',
          timeoutMs: 50,
          fetchImpl: abortFetch,
        }),
      (err: unknown) => {
        assert.ok(err instanceof UrlTraceError);
        assert.equal(err.status, 504);
        assert.equal(err.code, 'UPSTREAM_TIMEOUT');
        return true;
      },
    );

    const deadFetch: typeof fetch = async () => {
      throw new Error('ECONNREFUSED');
    };
    await assert.rejects(
      () =>
        traceUrlRedirects({
          url: 'https://dead.example.com/',
          fetchImpl: deadFetch,
        }),
      (err: unknown) => {
        assert.ok(err instanceof UrlTraceError);
        assert.equal(err.status, 502);
        assert.equal(err.code, 'DEAD_LINK');
        return true;
      },
    );
  });

  it('builds exact OPSEC prompt and POSTs { url } to /api/osint/url-trace', async () => {
    const sampleResult = {
      originalUrl: 'https://bit.ly/demo',
      hops: [
        { url: 'https://bit.ly/demo', statusCode: 301, location: 'https://example.org/?fbclid=xyz' },
        { url: 'https://example.org/?fbclid=xyz', statusCode: 200, location: null },
      ],
      finalUrl: 'https://example.org/?fbclid=xyz',
      trackingParams: { fbclid: 'xyz' },
    };

    const prompt = buildUrlTraceContextPrompt(sampleResult);
    assert.ok(prompt.includes(URL_TRACE_OPSEC_PROMPT));
    assert.ok(prompt.includes('[HTTP 301] https://bit.ly/demo'));
    assert.ok(prompt.includes('fbclid: xyz'));

    let capturedPath = '';
    let capturedBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      capturedPath = String(input);
      capturedBody = String(init?.body ?? '');
      return new Response(JSON.stringify(sampleResult), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };

    const res = await runBackendUrlTrace({
      url: 'https://bit.ly/demo',
      fetchImpl: mockFetch,
    });
    assert.equal(capturedPath, '/api/osint/url-trace');
    assert.deepEqual(JSON.parse(capturedBody), { url: 'https://bit.ly/demo' });
    assert.equal(res.finalUrl, 'https://example.org/?fbclid=xyz');
  });
});

describe('UrlTraceNode graph wiring', () => {
  it('allows TextNode and SearchNode to connect directly to UrlTraceNode', () => {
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
    const urlTraceNode = createOsintNode({
      nodeType: 'urlTraceNode',
      index: 3,
      existingNodes: [textNode, searchNode],
    });
    const domainNode = createOsintNode({
      nodeType: 'domainNode',
      index: 4,
      existingNodes: [textNode, searchNode, urlTraceNode],
    });

    const nodes = [textNode, searchNode, urlTraceNode, domainNode];

    assert.equal(
      isValidOsintConnection(
        {
          source: textNode.id,
          target: urlTraceNode.id,
          sourceHandle: HANDLE_IDS.TEXT_OUT,
          targetHandle: HANDLE_IDS.URL_TRACE_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: searchNode.id,
          target: urlTraceNode.id,
          sourceHandle: HANDLE_IDS.SEARCH_OUT,
          targetHandle: HANDLE_IDS.URL_TRACE_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: urlTraceNode.id,
          target: domainNode.id,
          sourceHandle: HANDLE_IDS.URL_TRACE_OUT,
          targetHandle: HANDLE_IDS.DOMAIN_IN,
        },
        nodes,
      ),
      true,
    );
  });
});
