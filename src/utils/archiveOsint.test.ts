import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  ARCHIVE_USER_AGENT,
  ArchiveReconError,
  buildArchiveHistoryPrompt,
  buildArchiveReconCdxUrl,
  parseArchiveReconCdxResponse,
  runBackendArchiveRecon,
  runWaybackArchiveRecon,
  sanitizeArchiveTarget,
} from './archiveOsint';

describe('sanitizeArchiveTarget & buildArchiveReconCdxUrl', () => {
  it('accepts domains or full URLs and constructs wildcard CDX URL with collapse=urlkey', () => {
    assert.deepEqual(sanitizeArchiveTarget(undefined, 'Example.COM/'), {
      valid: true,
      target: 'example.com',
    });
    assert.deepEqual(
      sanitizeArchiveTarget('https://sub.example.org/admin/*', undefined),
      { valid: true, target: 'sub.example.org/admin' },
    );

    const cdx = buildArchiveReconCdxUrl('example.com', 100);
    assert.match(cdx, /url=example\.com%2F\*/);
    assert.match(cdx, /output=json/);
    assert.match(cdx, /limit=100/);
    assert.match(cdx, /collapse=urlkey/);
  });

  it('rejects empty, whitespace, or invalid domain inputs', () => {
    assert.equal(sanitizeArchiveTarget('', '').valid, false);
    assert.equal(sanitizeArchiveTarget('bad domain.com').valid, false);
    assert.equal(sanitizeArchiveTarget('localhost').valid, false);
  });
});

describe('parseArchiveReconCdxResponse', () => {
  it('parses 4-column CDX matrix, deduplicates URLs, and computes first/latest capture dates', () => {
    const matrix = [
      ['timestamp', 'original', 'statuscode', 'mimetype'],
      ['20180510123000', 'https://example.com/admin/login.php', '200', 'text/html'],
      ['20140102091500', 'http://example.com/backup.sql', '200', 'application/sql'],
      ['20241122080000', 'https://example.com/admin/login.php', '403', 'text/html'],
      ['20210901184500', 'https://example.com/staging/v1', '301', 'text/html'],
    ];

    const res = parseArchiveReconCdxResponse(matrix, 'example.com');
    assert.equal(res.target, 'example.com');
    assert.equal(res.totalUniqueUrls, 3);
    assert.equal(res.firstTimestamp, '20140102091500');
    assert.equal(res.latestTimestamp, '20241122080000');
    assert.equal(res.firstCaptureDate, '2014-01-02 09:15 UTC');
    assert.equal(res.latestCaptureDate, '2024-11-22 08:00 UTC');
    assert.equal(
      res.urls[0].archiveUrl,
      'https://web.archive.org/web/20180510123000/https://example.com/admin/login.php',
    );
  });

  it('parses standard 7-column CDX matrix and handles empty/never-archived responses gracefully', () => {
    const sevenCol = [
      ['urlkey', 'timestamp', 'original', 'mimetype', 'statuscode', 'digest', 'length'],
      ['com,example)/', '20200101000000', 'https://example.com/', 'text/html', '200', 'ABC', '1234'],
    ];
    const parsed = parseArchiveReconCdxResponse(sevenCol, 'example.com');
    assert.equal(parsed.totalUniqueUrls, 1);
    assert.equal(parsed.urls[0].statusCode, '200');
    assert.equal(parsed.urls[0].mimeType, 'text/html');

    const empty = parseArchiveReconCdxResponse([], 'never-archived.example');
    assert.equal(empty.totalUniqueUrls, 0);
    assert.equal(empty.firstCaptureDate, null);
    assert.equal(empty.latestCaptureDate, null);
    assert.deepEqual(empty.urls, []);
  });
});

describe('runWaybackArchiveRecon & buildArchiveHistoryPrompt', () => {
  it('sends User-Agent header, handles 503 offline HTML & timeouts, and builds exact LLM prompt', async () => {
    let sentUserAgent = '';
    const okFetch: typeof fetch = async (_input, init) => {
      sentUserAgent = ((init?.headers ?? {}) as Record<string, string>)['User-Agent'] ?? '';
      return new Response(
        JSON.stringify([
          ['timestamp', 'original', 'statuscode', 'mimetype'],
          ['20190315100000', 'https://example.com/old-admin', '200', 'text/html'],
        ]),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const res = await runWaybackArchiveRecon({
      domain: 'example.com',
      fetchImpl: okFetch,
    });
    assert.equal(sentUserAgent, ARCHIVE_USER_AGENT);
    assert.equal(res.totalUniqueUrls, 1);

    const prompt = buildArchiveHistoryPrompt(res);
    assert.ok(
      prompt.startsWith(
        "Based on this list of historical URLs from the Wayback Machine, what can we infer about the target's past infrastructure? Look for exposed admin panels, old staging environments, deprecated file types, or leaked internal paths that are no longer active but might still be vulnerable.",
      ),
    );
    assert.match(prompt, /https:\/\/example\.com\/old-admin/);

    const offlineFetch: typeof fetch = async () =>
      new Response('<html>Temporarily Offline</html>', {
        status: 503,
        headers: { 'Content-Type': 'text/html' },
      });
    await assert.rejects(
      () => runWaybackArchiveRecon({ domain: 'example.com', fetchImpl: offlineFetch }),
      (err: unknown) =>
        err instanceof ArchiveReconError &&
        err.status === 503 &&
        err.code === 'ARCHIVE_TEMPORARILY_OFFLINE',
    );

    const abortFetch: typeof fetch = async () => {
      const err = new Error('aborted');
      err.name = 'AbortError';
      throw err;
    };
    await assert.rejects(
      () =>
        runWaybackArchiveRecon({
          domain: 'example.com',
          timeoutMs: 1000,
          retryDelayMs: 0,
          fetchImpl: abortFetch,
        }),
      (err: unknown) =>
        err instanceof ArchiveReconError &&
        err.status === 504 &&
        err.code === 'UPSTREAM_TIMEOUT',
    );

    // Retry once on HTTP 504 and succeed on 2nd attempt
    let calls504 = 0;
    const retry504Fetch: typeof fetch = async () => {
      calls504 += 1;
      if (calls504 === 1) {
        return new Response('Gateway Timeout', { status: 504 });
      }
      return new Response(
        JSON.stringify([
          ['timestamp', 'original', 'statuscode', 'mimetype'],
          ['20200101120000', 'https://example.com/v2', '200', 'text/html'],
        ]),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };
    const recovered504 = await runWaybackArchiveRecon({
      domain: 'example.com',
      retryDelayMs: 0,
      fetchImpl: retry504Fetch,
    });
    assert.equal(calls504, 2);
    assert.equal(recovered504.totalUniqueUrls, 1);

    // Retry once on timeout (AbortError) and succeed on 2nd attempt
    let callsAbort = 0;
    const retryAbortFetch: typeof fetch = async () => {
      callsAbort += 1;
      if (callsAbort === 1) {
        const err = new Error('aborted');
        err.name = 'AbortError';
        throw err;
      }
      return new Response(
        JSON.stringify([
          ['timestamp', 'original', 'statuscode', 'mimetype'],
          ['20210101120000', 'https://example.com/v3', '200', 'text/html'],
        ]),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };
    const recoveredAbort = await runWaybackArchiveRecon({
      domain: 'example.com',
      retryDelayMs: 0,
      fetchImpl: retryAbortFetch,
    });
    assert.equal(callsAbort, 2);
    assert.equal(recoveredAbort.totalUniqueUrls, 1);
  });

  it('POSTs to /api/osint/archive-recon via runBackendArchiveRecon', async () => {
    let sentUrl = '';
    let sentBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      sentUrl = String(input);
      sentBody = String(init?.body ?? '');
      return new Response(
        JSON.stringify({
          target: 'example.com',
          totalUniqueUrls: 0,
          firstCaptureDate: null,
          latestCaptureDate: null,
          firstTimestamp: null,
          latestTimestamp: null,
          urls: [],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const res = await runBackendArchiveRecon({
      target: 'example.com',
      fetchImpl: mockFetch,
    });
    assert.equal(sentUrl, '/api/osint/archive-recon');
    assert.deepEqual(JSON.parse(sentBody), {
      url: 'example.com',
      domain: 'example.com',
    });
    assert.equal(res.target, 'example.com');
  });
});
