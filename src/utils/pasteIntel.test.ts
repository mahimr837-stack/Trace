import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildPastebinViewUrl,
  buildPasteLeakPrompt,
  buildPsbdmpGetUrl,
  buildPsbdmpSearchUrl,
  extractPasteRawText,
  PASTE_LEAK_ANALYSIS_PROMPT,
  parsePsbdmpSearchResponse,
  PasteIntelError,
  runBackendPasteSearch,
  runPsbdmpPasteSearch,
  sanitizePasteQuery,
} from './pasteIntel';
import {
  createOsintNode,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';

const SAMPLE_SEARCH_ARRAY = [
  { id: 'AbCd1234', tags: 'sql, dump', time: '2026-10-01 12:00:00', length: 4200 },
  { id: 'EfGh5678', tags: ['combo', 'creds'], time: '2026-09-20 08:30:00', length: 850 },
  { id: 'IjKl9012', tags: '', time: '2026-09-15 19:45:00', length: 300 },
  { id: 'MnOp3456', tags: 'extra', time: '2026-09-10 04:00:00', length: 120 },
  { id: 'QrSt7890', tags: 'extra2', time: '2026-09-01 01:00:00', length: 90 },
];

describe('sanitizePasteQuery & URL builders', () => {
  it('trims valid queries and builds psbdmp & pastebin URLs', () => {
    const res = sanitizePasteQuery('  alice@acme.corp  ');
    assert.equal(res.valid, true);
    if (res.valid) {
      assert.equal(res.query, 'alice@acme.corp');
      assert.equal(
        buildPsbdmpSearchUrl(res.query),
        'https://psbdmp.ws/api/search/alice%40acme.corp',
      );
      assert.equal(
        buildPsbdmpGetUrl('AbCd1234'),
        'https://psbdmp.ws/api/get/AbCd1234',
      );
      assert.equal(
        buildPastebinViewUrl('AbCd1234'),
        'https://pastebin.com/AbCd1234',
      );
    }
  });

  it('rejects empty, newline, or overly long queries', () => {
    assert.equal(sanitizePasteQuery('').valid, false);
    assert.equal(sanitizePasteQuery('   ').valid, false);
    assert.equal(sanitizePasteQuery('a\nb').valid, false);
    assert.equal(sanitizePasteQuery('x'.repeat(201)).valid, false);
  });
});

describe('parsePsbdmpSearchResponse & extractPasteRawText', () => {
  it('parses both direct arrays and { count, data } envelopes cleanly', () => {
    const fromArray = parsePsbdmpSearchResponse(SAMPLE_SEARCH_ARRAY);
    assert.equal(fromArray.totalFound, 5);
    assert.equal(fromArray.hits.length, 5);
    assert.deepEqual(fromArray.hits[0].tags, ['sql', 'dump']);
    assert.deepEqual(fromArray.hits[1].tags, ['combo', 'creds']);
    assert.deepEqual(fromArray.hits[2].tags, []);

    const fromEnvelope = parsePsbdmpSearchResponse({
      count: 42,
      data: SAMPLE_SEARCH_ARRAY.slice(0, 2),
    });
    assert.equal(fromEnvelope.totalFound, 42);
    assert.equal(fromEnvelope.hits.length, 2);

    assert.deepEqual(parsePsbdmpSearchResponse(null), {
      totalFound: 0,
      hits: [],
    });
  });

  it('extracts text from JSON or plain text and truncates to 2000 characters', () => {
    const longText = 'A'.repeat(2500);
    const fromJson = extractPasteRawText({ content: longText });
    assert.equal(fromJson.rawText.length, 2000);
    assert.equal(fromJson.truncated, true);

    const shortRaw = extractPasteRawText('alice@acme.corp:hunter2');
    assert.equal(shortRaw.rawText, 'alice@acme.corp:hunter2');
    assert.equal(shortRaw.truncated, false);
  });
});

describe('runPsbdmpPasteSearch, buildPasteLeakPrompt & runBackendPasteSearch', () => {
  it('fetches top 3 paste raw texts in parallel and truncates each to 2000 chars', async () => {
    const fetchedUrls: string[] = [];
    const veryLongDump = 'INSERT INTO users VALUES ' + 'X'.repeat(2500);

    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      fetchedUrls.push(url);
      if (url.includes('/api/search/')) {
        return new Response(JSON.stringify(SAMPLE_SEARCH_ARRAY), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.endsWith('/api/get/AbCd1234')) {
        return new Response(JSON.stringify({ content: veryLongDump }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.endsWith('/api/get/EfGh5678')) {
        return new Response('alice@acme.corp:Password123!\nbob@acme.corp:qwerty', {
          status: 200,
          headers: { 'content-type': 'text/plain' },
        });
      }
      if (url.endsWith('/api/get/IjKl9012')) {
        return new Response('', { status: 404 });
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const result = await runPsbdmpPasteSearch({
      query: 'acme.corp',
      fetchImpl: mockFetch,
    });

    assert.equal(result.totalFound, 5);
    assert.equal(result.pastes.length, 3);
    assert.equal(fetchedUrls.length, 4); // 1 search + 3 gets
    assert.equal(result.pastes[0].id, 'AbCd1234');
    assert.equal(result.pastes[0].rawText.length, 2000);
    assert.equal(result.pastes[0].truncated, true);
    assert.equal(
      result.pastes[1].rawText,
      'alice@acme.corp:Password123!\nbob@acme.corp:qwerty',
    );
    assert.equal(result.pastes[2].rawText, '');
  });

  it('handles 404/empty search gracefully and throws 504 on timeout', async () => {
    const emptyFetch: typeof fetch = async () =>
      new Response('[]', { status: 200 });
    const emptyRes = await runPsbdmpPasteSearch({
      query: 'clean.example.org',
      fetchImpl: emptyFetch,
    });
    assert.equal(emptyRes.totalFound, 0);
    assert.deepEqual(emptyRes.pastes, []);

    const abortFetch: typeof fetch = async () => {
      const err = new Error('aborted');
      err.name = 'AbortError';
      throw err;
    };
    await assert.rejects(
      () =>
        runPsbdmpPasteSearch({
          query: 'timeout.example.org',
          timeoutMs: 50,
          fetchImpl: abortFetch,
        }),
      (err: unknown) => {
        assert.ok(err instanceof PasteIntelError);
        assert.equal(err.status, 504);
        assert.equal(err.code, 'UPSTREAM_TIMEOUT');
        return true;
      },
    );

    const dnsDeadFetch: typeof fetch = async () => {
      const err = new TypeError('fetch failed');
      (err as TypeError & { cause?: unknown }).cause = Object.assign(
        new Error('getaddrinfo ENOTFOUND psbdmp.ws'),
        { code: 'ENOTFOUND' },
      );
      throw err;
    };
    await assert.rejects(
      () =>
        runPsbdmpPasteSearch({
          query: 'dead.example.org',
          fetchImpl: dnsDeadFetch,
        }),
      (err: unknown) =>
        err instanceof PasteIntelError &&
        err.status === 502 &&
        err.code === 'UPSTREAM_DEAD',
    );
  });

  it('embeds exact leak analysis prompt and POSTs { query } to /api/osint/paste-search', async () => {
    const sampleResult = {
      query: 'alice@acme.corp',
      totalFound: 2,
      pastes: [
        {
          id: 'AbCd1234',
          time: '2026-10-01 12:00:00',
          tags: ['creds'],
          rawText: 'alice@acme.corp:Winter2026!',
        },
      ],
    };

    const prompt = buildPasteLeakPrompt(sampleResult);
    assert.ok(prompt.includes(PASTE_LEAK_ANALYSIS_PROMPT));
    assert.ok(prompt.includes('Target Query: alice@acme.corp'));
    assert.ok(prompt.includes('alice@acme.corp:Winter2026!'));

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

    const backendRes = await runBackendPasteSearch({
      query: 'alice@acme.corp',
      fetchImpl: mockFetch,
    });
    assert.equal(capturedPath, '/api/osint/paste-search');
    assert.deepEqual(JSON.parse(capturedBody), { query: 'alice@acme.corp' });
    assert.equal(backendRes.totalFound, 2);
  });
});

describe('PasteNode graph wiring', () => {
  it('allows TextNode and SearchNode to connect directly to PasteNode', () => {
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
    const pasteNode = createOsintNode({
      nodeType: 'pasteNode',
      index: 3,
      existingNodes: [textNode, searchNode],
    });
    const reportNode = createOsintNode({
      nodeType: 'reportNode',
      index: 4,
      existingNodes: [textNode, searchNode, pasteNode],
    });

    const nodes = [textNode, searchNode, pasteNode, reportNode];

    assert.equal(
      isValidOsintConnection(
        {
          source: textNode.id,
          target: pasteNode.id,
          sourceHandle: HANDLE_IDS.TEXT_OUT,
          targetHandle: HANDLE_IDS.PASTE_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: searchNode.id,
          target: pasteNode.id,
          sourceHandle: HANDLE_IDS.SEARCH_OUT,
          targetHandle: HANDLE_IDS.PASTE_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: pasteNode.id,
          target: reportNode.id,
          sourceHandle: HANDLE_IDS.PASTE_OUT,
          targetHandle: HANDLE_IDS.REPORT_IN,
        },
        nodes,
      ),
      true,
    );
  });
});
