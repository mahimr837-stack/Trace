import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildCensysFaviconUrl,
  buildShodanFaviconUrl,
  extractFaviconUrlFromHtml,
  FaviconHashError,
  isValidFaviconResponse,
  runBackendFaviconHash,
  sanitizeFaviconDomain,
} from './faviconHash';
import {
  computeFaviconMd5,
  computeShodanFaviconHash,
  fetchAndHashFavicon,
  formatShodanBase64,
} from './faviconHashServer';
import {
  createOsintNode,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';

// Minimal valid 16-byte ICO header + payload for testing
const SAMPLE_ICO_BYTES = Buffer.from([
  0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x01,
  0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x30, 0x00,
]);

describe('sanitizeFaviconDomain & extractFaviconUrlFromHtml', () => {
  it('normalizes public domains and rejects private/localhost/invalid inputs', () => {
    const ok = sanitizeFaviconDomain('  https://GitHub.COM/login  ');
    assert.equal(ok.valid, true);
    if (ok.valid) {
      assert.equal(ok.domain, 'github.com');
    }

    assert.equal(sanitizeFaviconDomain('').valid, false);
    assert.equal(sanitizeFaviconDomain('localhost').valid, false);
    assert.equal(sanitizeFaviconDomain('127.0.0.1').valid, false);
    assert.equal(sanitizeFaviconDomain('192.168.1.1').valid, false);
  });

  it('extracts and resolves <link rel="icon"> and <link rel="shortcut icon"> URLs', () => {
    const html1 = `
      <html><head>
        <link rel="apple-touch-icon" href="/apple.png" />
        <link href="/static/brand.ico?v=2" rel="shortcut icon" type="image/x-icon" />
      </head></html>
    `;
    assert.equal(
      extractFaviconUrlFromHtml(html1, 'https://example.org/'),
      'https://example.org/static/brand.ico?v=2',
    );

    const html2 = `
      <html><head>
        <link rel="icon" href="//cdn.example.org/favicons/site.png" />
      </head></html>
    `;
    assert.equal(
      extractFaviconUrlFromHtml(html2, 'https://example.org/'),
      'https://cdn.example.org/favicons/site.png',
    );

    assert.equal(
      extractFaviconUrlFromHtml('<html><head><title>No icon</title></head></html>', 'https://example.org/'),
      null,
    );
  });
});

describe('Shodan MMH3 & Censys MD5 favicon hashing', () => {
  it('formats base64 with 76-character line wrapping and trailing newline', () => {
    const raw = Buffer.alloc(120, 0x41); // 160 base64 chars -> 76 + 76 + 8
    const formatted = formatShodanBase64(raw);
    const lines = formatted.split('\n');
    assert.equal(lines.length, 4); // 3 content lines + trailing empty after final \n
    assert.equal(lines[0].length, 76);
    assert.equal(lines[1].length, 76);
    assert.equal(lines[2].length, 8);
    assert.equal(lines[3], '');
  });

  it('computes deterministic signed 32-bit mmh3 and MD5 hashes and builds pivot URLs', () => {
    const helloBytes = Buffer.from('hello', 'utf8');
    // codecs.encode(b'hello', 'base64') == b'aGVsbG8=\n', mmh3.hash(b'aGVsbG8=\n', 0) == 1155597304
    assert.equal(computeShodanFaviconHash(helloBytes), 1155597304);
    assert.equal(
      computeFaviconMd5(helloBytes),
      '5d41402abc4b2a76b9719d911017c592',
    );

    const shodanUrl = buildShodanFaviconUrl(-123456789);
    assert.equal(
      shodanUrl,
      'https://www.shodan.io/search?query=http.favicon.hash%3A-123456789',
    );

    const censysUrl = buildCensysFaviconUrl('5d41402abc4b2a76b9719d911017c592');
    assert.equal(
      censysUrl,
      'https://search.censys.io/search?resource=hosts&q=services.http.response.favicons.md5_hash%3A5d41402abc4b2a76b9719d911017c592',
    );
  });

  it('distinguishes valid icon responses from HTML error pages', () => {
    assert.equal(isValidFaviconResponse('image/x-icon', SAMPLE_ICO_BYTES), true);
    assert.equal(isValidFaviconResponse('application/octet-stream', SAMPLE_ICO_BYTES), true);
    assert.equal(
      isValidFaviconResponse('text/html', Buffer.from('<!DOCTYPE html><html>404</html>')),
      false,
    );
    assert.equal(isValidFaviconResponse('image/png', Buffer.alloc(0)), false);
  });
});

describe('fetchAndHashFavicon & runBackendFaviconHash', () => {
  it('discovers favicon from HTML link tag and falls back to /favicon.ico when absent', async () => {
    const htmlWithIconFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url === 'https://target.example.com/') {
        return new Response(
          '<html><head><link rel="icon" href="/img/custom.ico"></head></html>',
          { status: 200, headers: { 'content-type': 'text/html' } },
        );
      }
      if (url === 'https://target.example.com/img/custom.ico') {
        return new Response(new Uint8Array(SAMPLE_ICO_BYTES), {
          status: 200,
          headers: { 'content-type': 'image/x-icon' },
        });
      }
      return new Response('Not found', { status: 404 });
    };

    const discovered = await fetchAndHashFavicon({
      domain: 'target.example.com',
      fetchImpl: htmlWithIconFetch,
    });
    assert.equal(discovered.faviconUrl, 'https://target.example.com/img/custom.ico');
    assert.equal(discovered.hash, computeShodanFaviconHash(SAMPLE_ICO_BYTES));
    assert.equal(discovered.md5, computeFaviconMd5(SAMPLE_ICO_BYTES));

    const fallbackFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url === 'https://fallback.example.com/') {
        return new Response('<html><head><title>Plain</title></head></html>', {
          status: 200,
        });
      }
      if (url === 'https://fallback.example.com/favicon.ico') {
        return new Response(new Uint8Array(SAMPLE_ICO_BYTES), {
          status: 200,
          headers: { 'content-type': 'image/x-icon' },
        });
      }
      return new Response('Not found', { status: 404 });
    };

    const fallback = await fetchAndHashFavicon({
      domain: 'fallback.example.com',
      fetchImpl: fallbackFetch,
    });
    assert.equal(fallback.faviconUrl, 'https://fallback.example.com/favicon.ico');
    assert.equal(fallback.hash, computeShodanFaviconHash(SAMPLE_ICO_BYTES));
  });

  it('handles missing favicons (404) and timeouts (504) gracefully', async () => {
    const missingFetch: typeof fetch = async () =>
      new Response('<html>Not Found</html>', {
        status: 404,
        headers: { 'content-type': 'text/html' },
      });

    await assert.rejects(
      () =>
        fetchAndHashFavicon({
          domain: 'noicon.example.com',
          fetchImpl: missingFetch,
        }),
      (err: unknown) => {
        assert.ok(err instanceof FaviconHashError);
        assert.equal(err.status, 404);
        assert.equal(err.code, 'FAVICON_NOT_FOUND');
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
        fetchAndHashFavicon({
          domain: 'slow.example.com',
          timeoutMs: 50,
          fetchImpl: abortFetch,
        }),
      (err: unknown) => {
        assert.ok(err instanceof FaviconHashError);
        assert.equal(err.status, 504);
        assert.equal(err.code, 'UPSTREAM_TIMEOUT');
        return true;
      },
    );
  });

  it('POSTs { domain } to /api/osint/favicon-hash via runBackendFaviconHash', async () => {
    let capturedPath = '';
    let capturedBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      capturedPath = String(input);
      capturedBody = String(init?.body ?? '');
      return new Response(
        JSON.stringify({
          domain: 'github.com',
          faviconUrl: 'https://github.githubassets.com/favicons/favicon.svg',
          hash: 1155597304,
          md5: '5d41402abc4b2a76b9719d911017c592',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    };

    const res = await runBackendFaviconHash({
      domain: 'github.com',
      fetchImpl: mockFetch,
    });
    assert.equal(capturedPath, '/api/osint/favicon-hash');
    assert.deepEqual(JSON.parse(capturedBody), { domain: 'github.com' });
    assert.equal(res.hash, 1155597304);
  });
});

describe('FaviconNode graph wiring', () => {
  it('allows TextNode and DomainNode to connect directly to FaviconNode', () => {
    const textNode = createOsintNode({
      nodeType: 'textNode',
      index: 1,
      existingNodes: [],
    });
    const domainNode = createOsintNode({
      nodeType: 'domainNode',
      index: 2,
      existingNodes: [textNode],
    });
    const faviconNode = createOsintNode({
      nodeType: 'faviconNode',
      index: 3,
      existingNodes: [textNode, domainNode],
    });
    const shodanNode = createOsintNode({
      nodeType: 'shodanNode',
      index: 4,
      existingNodes: [textNode, domainNode, faviconNode],
    });

    const nodes = [textNode, domainNode, faviconNode, shodanNode];

    assert.equal(
      isValidOsintConnection(
        {
          source: textNode.id,
          target: faviconNode.id,
          sourceHandle: HANDLE_IDS.TEXT_OUT,
          targetHandle: HANDLE_IDS.FAVICON_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: domainNode.id,
          target: faviconNode.id,
          sourceHandle: HANDLE_IDS.DOMAIN_OUT,
          targetHandle: HANDLE_IDS.FAVICON_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: faviconNode.id,
          target: shodanNode.id,
          sourceHandle: HANDLE_IDS.FAVICON_OUT,
          targetHandle: HANDLE_IDS.SHODAN_IN,
        },
        nodes,
      ),
      true,
    );
  });
});
