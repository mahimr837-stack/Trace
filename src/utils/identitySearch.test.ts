import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildGravatarProfileUrl,
  buildIdentityFootprintPrompt,
  enumerateIdentity,
  runBackendIdentitySearch,
  sanitizeIdentityQuery,
  type IdentityPlatformSpec,
} from './identitySearch';

describe('sanitizeIdentityQuery', () => {
  it('normalizes valid usernames and strips leading @ signs', () => {
    const res = sanitizeIdentityQuery('  @@octocat_01  ', 'username');
    assert.equal(res.valid, true);
    assert.equal(res.normalized, 'octocat_01');
    assert.equal(res.derivedHandle, 'octocat_01');
  });

  it('rejects empty or unsafe usernames', () => {
    assert.equal(sanitizeIdentityQuery('   ', 'username').valid, false);
    assert.equal(sanitizeIdentityQuery('user; rm -rf /', 'username').valid, false);
    assert.equal(sanitizeIdentityQuery('bad/handle', 'username').valid, false);
  });

  it('validates emails and derives local handle', () => {
    const res = sanitizeIdentityQuery('  Alice.Dev@Example.COM ', 'email');
    assert.equal(res.valid, true);
    assert.equal(res.normalized, 'alice.dev@example.com');
    assert.equal(res.derivedHandle, 'alice.dev');
  });

  it('rejects malformed email addresses', () => {
    assert.equal(sanitizeIdentityQuery('not-an-email', 'email').valid, false);
    assert.equal(sanitizeIdentityQuery('@missing.com', 'email').valid, false);
  });
});

describe('buildGravatarProfileUrl', () => {
  it('computes a normalized lowercase SHA-256 Gravatar URL', async () => {
    const urlA = await buildGravatarProfileUrl('  Alice@Example.com ');
    const urlB = await buildGravatarProfileUrl('alice@example.com');
    assert.equal(urlA, urlB);
    assert.match(urlA, /^https:\/\/gravatar\.com\/[0-9a-f]{64}$/);
  });
});

describe('enumerateIdentity', () => {
  const testPlatforms: readonly IdentityPlatformSpec[] = [
    {
      platform: 'GitHub',
      buildUrl: (u) => `https://github.com/${u}`,
      method: 'HEAD',
    },
    {
      platform: 'Steam',
      buildUrl: (u) => `https://steamcommunity.com/id/${u}`,
      method: 'GET',
      notFoundMarkers: ['the specified profile could not be found'],
    },
    {
      platform: 'SlowSite',
      buildUrl: (u) => `https://slow.example/${u}`,
      method: 'HEAD',
    },
  ];

  it('classifies HTTP 200, HTTP 404, soft-404, and isolates per-platform timeouts via Promise.allSettled', async () => {
    let slowAborted = false;
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.includes('github.com/octocat')) {
        return new Response(null, { status: 200 });
      }
      if (url.includes('steamcommunity.com/id/octocat')) {
        return new Response('<html>The specified profile could not be found.</html>', {
          status: 200,
        });
      }
      if (url.includes('slow.example/octocat')) {
        return await new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            slowAborted = true;
            const err = new Error('Aborted');
            err.name = 'AbortError';
            reject(err);
          });
        });
      }
      return new Response(null, { status: 404 });
    };

    const results = await enumerateIdentity({
      query: 'octocat',
      type: 'username',
      timeoutMs: 60,
      fetchImpl: mockFetch,
      platforms: testPlatforms,
    });

    assert.equal(slowAborted, true, 'Expected slow platform request to be aborted by timeout');
    assert.deepEqual(results, [
      { platform: 'GitHub', url: 'https://github.com/octocat', status: 'found' },
      {
        platform: 'Steam',
        url: 'https://steamcommunity.com/id/octocat',
        status: 'not_found',
      },
      {
        platform: 'SlowSite',
        url: 'https://slow.example/octocat',
        status: 'not_found',
      },
    ]);
  });

  it('checks Gravatar plus derived local-part handle when type is email', async () => {
    const requestedUrls: string[] = [];
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      requestedUrls.push(url);
      if (url.startsWith('https://gravatar.com/')) {
        return new Response(null, { status: 200 });
      }
      return new Response(null, { status: 404 });
    };

    const results = await enumerateIdentity({
      query: 'investigator@example.com',
      type: 'email',
      timeoutMs: 500,
      fetchImpl: mockFetch,
      platforms: [testPlatforms[0]],
    });

    assert.equal(results.length, 2);
    assert.equal(results[0].platform, 'Gravatar');
    assert.equal(results[0].status, 'found');
    assert.equal(results[1].platform, 'GitHub');
    assert.equal(results[1].url, 'https://github.com/investigator');
    assert.equal(results[1].status, 'not_found');
    assert.equal(requestedUrls.length, 2);
  });
});

describe('buildIdentityFootprintPrompt', () => {
  it('embeds the exact footprint analysis prompt and includes only confirmed hits', () => {
    const prompt = buildIdentityFootprintPrompt({
      query: 'octocat',
      type: 'username',
      results: [
        { platform: 'GitHub', url: 'https://github.com/octocat', status: 'found' },
        { platform: 'Steam', url: 'https://steamcommunity.com/id/octocat', status: 'not_found' },
      ],
    });

    assert.ok(
      prompt.includes(
        "Based on the platforms where this username/email is registered, what can we infer about the target's persona, interests, profession, or likely geographic region? Note any patterns in the platforms they chose to use.",
      ),
    );
    assert.ok(prompt.includes('- GitHub: https://github.com/octocat'));
    assert.ok(!prompt.includes('steamcommunity.com'));
  });
});

describe('runBackendIdentitySearch', () => {
  it('POSTs query and type to /api/osint/identity-search and returns parsed array', async () => {
    let capturedUrl = '';
    let capturedBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      capturedBody = String(init?.body ?? '');
      return new Response(
        JSON.stringify([
          { platform: 'GitHub', url: 'https://github.com/octocat', status: 'found' },
        ]),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const results = await runBackendIdentitySearch({
      query: 'octocat',
      type: 'username',
      fetchImpl: mockFetch,
    });

    assert.equal(capturedUrl, '/api/osint/identity-search');
    assert.deepEqual(JSON.parse(capturedBody), {
      query: 'octocat',
      type: 'username',
    });
    assert.deepEqual(results, [
      { platform: 'GitHub', url: 'https://github.com/octocat', status: 'found' },
    ]);
  });

  it('surfaces backend error message on non-2xx responses', async () => {
    const mockFetch: typeof fetch = async () =>
      new Response(JSON.stringify({ error: 'Invalid query' }), { status: 400 });

    await assert.rejects(
      () =>
        runBackendIdentitySearch({
          query: '',
          type: 'username',
          fetchImpl: mockFetch,
        }),
      /Invalid query/,
    );
  });
});
