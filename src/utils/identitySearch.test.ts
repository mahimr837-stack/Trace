import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildGravatarProfileUrl,
  buildIdentityFootprintPrompt,
  runBackendIdentitySearch,
  sanitizeIdentityQuery,
} from './identitySearch';
import {
  checkUsernameOnSite,
  runSherlockScan,
  SHERLOCK_SITES,
  SHERLOCK_SOURCE_LABEL,
  type SherlockSiteConfig,
} from './sherlockEngine';

describe('Bundled Sherlock site database', () => {
  it('loads 400+ site definitions and excludes $schema metadata keys', () => {
    const keys = Object.keys(SHERLOCK_SITES);
    assert.ok(
      keys.length >= 400,
      `Expected >= 400 bundled Sherlock sites, got ${keys.length}`,
    );
    assert.equal('$schema' in SHERLOCK_SITES, false);
    assert.ok(SHERLOCK_SITES.GitHub?.url.includes('{}'));
  });
});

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

describe('checkUsernameOnSite', () => {
  it('short-circuits with NOT_FOUND and regex_rejected without making a network request when regexCheck fails', async () => {
    let fetchCalled = false;
    const mockFetch: typeof fetch = async () => {
      fetchCalled = true;
      return new Response('should not run', { status: 200 });
    };

    const siteConfig: SherlockSiteConfig = {
      url: 'https://www.github.com/{}',
      errorType: 'status_code',
      regexCheck: '^[a-zA-Z0-9](?:[a-zA-Z0-9]|-(?=[a-zA-Z0-9])){0,38}$',
    };

    const res = await checkUsernameOnSite('invalid..handle', 'GitHub', siteConfig, {
      fetchImpl: mockFetch,
    });

    assert.equal(fetchCalled, false, 'Expected fetch not to be called when regexCheck rejects');
    assert.deepEqual(res, {
      status: 'NOT_FOUND',
      reason: 'regex_rejected',
    });
  });

  it('evaluates status_code errorType for HTTP 200, 404, 403, 429, and 500', async () => {
    const siteConfig: SherlockSiteConfig = {
      url: 'https://status.example/u/{}',
      errorType: 'status_code',
    };

    const makeFetch = (status: number): typeof fetch => async () =>
      new Response('', { status });

    const found = await checkUsernameOnSite('octocat', 'StatusSite', siteConfig, {
      fetchImpl: makeFetch(200),
    });
    assert.equal(found.status, 'FOUND');
    assert.equal(found.httpStatus, 200);

    const notFound = await checkUsernameOnSite('ghost', 'StatusSite', siteConfig, {
      fetchImpl: makeFetch(404),
    });
    assert.equal(notFound.status, 'NOT_FOUND');
    assert.equal(notFound.httpStatus, 404);

    const blocked403 = await checkUsernameOnSite('waf', 'StatusSite', siteConfig, {
      fetchImpl: makeFetch(403),
    });
    assert.equal(blocked403.status, 'BLOCKED');
    assert.equal(blocked403.httpStatus, 403);

    const blocked429 = await checkUsernameOnSite('ratelimit', 'StatusSite', siteConfig, {
      fetchImpl: makeFetch(429),
    });
    assert.equal(blocked429.status, 'BLOCKED');
    assert.equal(blocked429.httpStatus, 429);

    const unknown500 = await checkUsernameOnSite('err', 'StatusSite', siteConfig, {
      fetchImpl: makeFetch(500),
    });
    assert.equal(unknown500.status, 'UNKNOWN');
    assert.equal(unknown500.httpStatus, 500);
  });

  it('evaluates message errorType (body containing errorMsg -> NOT_FOUND, clean 200 -> FOUND, 403 -> BLOCKED)', async () => {
    const siteConfig: SherlockSiteConfig = {
      url: 'https://forum.example/member/{}',
      errorType: 'message',
      errorMsg: 'The specified member cannot be found',
    };

    const soft404 = await checkUsernameOnSite('nobody', 'ForumSite', siteConfig, {
      fetchImpl: async () =>
        new Response('<html><body>The specified member cannot be found.</body></html>', {
          status: 200,
        }),
    });
    assert.equal(soft404.status, 'NOT_FOUND');
    assert.equal(soft404.reason, 'error_message_matched');

    const hit = await checkUsernameOnSite('octocat', 'ForumSite', siteConfig, {
      fetchImpl: async () =>
        new Response('<html><body><h1>Member: octocat</h1></body></html>', {
          status: 200,
        }),
    });
    assert.equal(hit.status, 'FOUND');
    assert.equal(hit.httpStatus, 200);

    const blocked = await checkUsernameOnSite('octocat', 'ForumSite', siteConfig, {
      fetchImpl: async () =>
        new Response('<html>Attention Required! Cloudflare</html>', {
          status: 403,
        }),
    });
    assert.equal(blocked.status, 'BLOCKED');
    assert.equal(blocked.httpStatus, 403);
  });

  it('evaluates response_url errorType (meaningful redirect -> NOT_FOUND, matching final URL -> FOUND)', async () => {
    const siteConfig: SherlockSiteConfig = {
      url: 'https://social.example/users/{}',
      errorType: 'response_url',
    };

    const redirectedFetch: typeof fetch = async () => {
      const res = new Response('', { status: 200 });
      Object.defineProperty(res, 'url', {
        value: 'https://social.example/login?missing=1',
      });
      return res;
    };

    const redirected = await checkUsernameOnSite('ghost', 'SocialSite', siteConfig, {
      fetchImpl: redirectedFetch,
    });
    assert.equal(redirected.status, 'NOT_FOUND');
    assert.equal(redirected.reason, 'redirected');

    const stayedFetch: typeof fetch = async () => {
      const res = new Response('profile', { status: 200 });
      Object.defineProperty(res, 'url', {
        value: 'https://www.social.example/users/octocat/',
      });
      return res;
    };

    const matched = await checkUsernameOnSite('octocat', 'SocialSite', siteConfig, {
      fetchImpl: stayedFetch,
    });
    assert.equal(matched.status, 'FOUND');
  });
});

describe('runSherlockScan', () => {
  it('enforces a concurrency limit of at most 10 concurrent requests and sorts FOUND -> BLOCKED -> UNKNOWN -> NOT_FOUND', async () => {
    const mockSites: Record<string, SherlockSiteConfig> = {};
    for (let i = 0; i < 32; i += 1) {
      const padded = String(i).padStart(2, '0');
      mockSites[`Site_${padded}`] = {
        url: `https://site-${padded}.example/u/{}`,
        errorType: 'status_code',
      };
    }

    let inFlight = 0;
    let maxInFlight = 0;

    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      inFlight += 1;
      if (inFlight > maxInFlight) {
        maxInFlight = inFlight;
      }

      await new Promise((resolve) => setTimeout(resolve, 18));
      inFlight -= 1;

      if (url.includes('site-03') || url.includes('site-15')) {
        return new Response('', { status: 200 });
      }
      if (url.includes('site-07')) {
        return new Response('', { status: 403 });
      }
      if (url.includes('site-11')) {
        return new Response('', { status: 502 });
      }
      return new Response('', { status: 404 });
    };

    const scan = await runSherlockScan('octocat', {
      sites: mockSites,
      concurrency: 10,
      fetchImpl: mockFetch,
    });

    assert.ok(
      maxInFlight <= 10,
      `Expected at most 10 concurrent requests, observed ${maxInFlight}`,
    );
    assert.equal(maxInFlight, 10, 'Expected worker pool to saturate up to 10 concurrent requests');
    assert.deepEqual(scan.summary, {
      found: 2,
      blocked: 1,
      unknown: 1,
      notFound: 28,
      total: 32,
    });

    // Verify sorting order: FOUND first, then BLOCKED, then UNKNOWN, then NOT_FOUND
    assert.equal(scan.results[0].status, 'FOUND');
    assert.equal(scan.results[1].status, 'FOUND');
    assert.equal(scan.results[2].status, 'BLOCKED');
    assert.equal(scan.results[3].status, 'UNKNOWN');
    assert.equal(scan.results[4].status, 'NOT_FOUND');

    // Verify provenance stamp
    assert.equal(scan.metadata?.observation, 'RETRIEVED');
    assert.equal(scan.metadata?.confidence, 'LOW');
    assert.equal(scan.metadata?.source, SHERLOCK_SOURCE_LABEL);
  });

  it('checks Gravatar SHA-256 email hash plus local-part username when type is email', async () => {
    const requestedUrls: string[] = [];
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      requestedUrls.push(url);
      if (url.startsWith('https://gravatar.com/')) {
        return new Response('', { status: 200 });
      }
      return new Response('', { status: 404 });
    };

    const scan = await runSherlockScan('investigator@example.com', {
      type: 'email',
      sites: {
        GitHub: {
          url: 'https://github.com/{}',
          errorType: 'status_code',
        },
      },
      fetchImpl: mockFetch,
    });

    assert.equal(scan.summary.total, 2);
    assert.equal(scan.summary.found, 1);
    assert.equal(scan.results[0].site, 'Gravatar');
    assert.equal(scan.results[0].status, 'FOUND');
    assert.equal(scan.results[1].site, 'GitHub');
    assert.equal(scan.results[1].url, 'https://github.com/investigator');
    assert.equal(scan.results[1].status, 'NOT_FOUND');
    assert.equal(requestedUrls.length, 2);
  });
});

describe('buildIdentityFootprintPrompt', () => {
  it('feeds ONLY FOUND and BLOCKED results to the LLM and excludes NOT_FOUND and UNKNOWN', () => {
    const prompt = buildIdentityFootprintPrompt({
      query: 'octocat',
      type: 'username',
      results: [
        {
          site: 'GitHub',
          platform: 'GitHub',
          url: 'https://github.com/octocat',
          status: 'FOUND',
        },
        {
          site: 'Reddit',
          platform: 'Reddit',
          url: 'https://www.reddit.com/user/octocat',
          status: 'BLOCKED',
        },
        {
          site: 'Steam',
          platform: 'Steam',
          url: 'https://steamcommunity.com/id/octocat',
          status: 'NOT_FOUND',
        },
        {
          site: 'BrokenSite',
          platform: 'BrokenSite',
          url: 'https://broken.example/octocat',
          status: 'UNKNOWN',
        },
      ],
    });

    assert.ok(prompt.includes('- GitHub: https://github.com/octocat'));
    assert.ok(prompt.includes('- Reddit: https://www.reddit.com/user/octocat'));
    assert.ok(!prompt.includes('steamcommunity.com'));
    assert.ok(!prompt.includes('broken.example'));
  });
});

describe('runBackendIdentitySearch', () => {
  it('POSTs query and type to /api/osint/identity-search and parses structured Sherlock response', async () => {
    let capturedUrl = '';
    let capturedBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      capturedBody = String(init?.body ?? '');
      return new Response(
        JSON.stringify({
          query: 'octocat',
          summary: {
            found: 1,
            blocked: 1,
            notFound: 0,
            unknown: 0,
            total: 2,
          },
          durationMs: 1250,
          results: [
            {
              site: 'GitHub',
              url: 'https://github.com/octocat',
              status: 'FOUND',
              confidence: 'LOW',
            },
            {
              site: 'Reddit',
              url: 'https://www.reddit.com/user/octocat',
              status: 'BLOCKED',
              confidence: 'LOW',
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const response = await runBackendIdentitySearch({
      query: 'octocat',
      type: 'username',
      fetchImpl: mockFetch,
    });

    assert.equal(capturedUrl, '/api/osint/identity-search');
    assert.deepEqual(JSON.parse(capturedBody), {
      query: 'octocat',
      type: 'username',
    });
    assert.equal(response.summary.found, 1);
    assert.equal(response.summary.blocked, 1);
    assert.equal(response.summary.total, 2);
    assert.equal(response.results[0].site, 'GitHub');
    assert.equal(response.results[0].status, 'FOUND');
    assert.equal(response.results[1].site, 'Reddit');
    assert.equal(response.results[1].status, 'BLOCKED');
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
