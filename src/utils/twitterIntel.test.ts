import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildTwitterBehaviorPrompt,
  buildTwitterSyndicationUrl,
  extractNextDataJsonFromHtml,
  parseTwitterSyndicationHtml,
  runBackendTwitterIntel,
  runTwitterSyndicationIntel,
  sanitizeTwitterUsername,
  TWITTER_BEHAVIOR_ANALYSIS_PROMPT,
  TWITTER_USER_AGENT,
  TwitterIntelError,
} from './twitterIntel';
import {
  createOsintNode,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';

function buildSampleSyndicationHtml(tweetCount = 3): string {
  const entries = Array.from({ length: tweetCount }, (_, idx) => ({
    type: 'tweet',
    content: {
      tweet: {
        id_str: `18000000000000000${idx}`,
        full_text: `OSINT research note #${idx + 1}: analyzing DNS & TLS certs from Berlin.`,
        created_at: `Tue Oct 0${(idx % 9) + 1} 14:2${idx % 6}:00 +0000 2026`,
        favorite_count: 42 + idx * 10,
        retweet_count: 7 + idx,
        user: {
          name: 'Alex Researcher',
          screen_name: 'alex_osint',
          description: 'Security researcher & reverse engineer.',
          followers_count: 14200,
          location: 'Berlin, DE',
        },
      },
    },
  }));

  const nextData = {
    props: {
      pageProps: {
        timeline: {
          entries,
        },
      },
    },
  };

  return `<!DOCTYPE html><html><head><title>Timeline</title></head><body><div id="__next"></div><script id="__NEXT_DATA__" type="application/json">${JSON.stringify(nextData)}</script></body></html>`;
}

describe('sanitizeTwitterUsername & buildTwitterSyndicationUrl', () => {
  it('strips @ prefix, parses x.com/twitter.com URLs, and constructs syndication URL', () => {
    const a = sanitizeTwitterUsername(' @alex_osint ');
    assert.equal(a.valid, true);
    if (a.valid) {
      assert.equal(a.username, 'alex_osint');
      assert.equal(
        buildTwitterSyndicationUrl(a.username),
        'https://syndication.twitter.com/srv/timeline-profile/screen-name/alex_osint',
      );
    }

    const b = sanitizeTwitterUsername('https://x.com/jack?s=20');
    assert.equal(b.valid, true);
    if (b.valid) {
      assert.equal(b.username, 'jack');
    }

    const c = sanitizeTwitterUsername('https://twitter.com/bellingcat/status/123');
    assert.equal(c.valid, true);
    if (c.valid) {
      assert.equal(c.username, 'bellingcat');
    }
  });

  it('rejects empty, malformed, or overly long usernames', () => {
    assert.equal(sanitizeTwitterUsername('').valid, false);
    assert.equal(sanitizeTwitterUsername('bad-handle').valid, false);
    assert.equal(sanitizeTwitterUsername('this_username_is_too_long').valid, false);
  });
});

describe('extractNextDataJsonFromHtml & parseTwitterSyndicationHtml', () => {
  it('extracts __NEXT_DATA__ JSON, profile bio/followers, and caps tweets at latest 10', () => {
    const html = buildSampleSyndicationHtml(13);
    const rawJson = extractNextDataJsonFromHtml(html);
    assert.ok(rawJson && typeof rawJson === 'object');

    const parsed = parseTwitterSyndicationHtml(html, 'alex_osint');
    assert.equal(parsed.profile.username, 'alex_osint');
    assert.equal(parsed.profile.name, 'Alex Researcher');
    assert.equal(
      parsed.profile.description,
      'Security researcher & reverse engineer.',
    );
    assert.equal(parsed.profile.followers_count, 14200);
    assert.equal(parsed.profile.location, 'Berlin, DE');

    assert.equal(parsed.tweets.length, 10);
    assert.equal(parsed.tweets[0].id, '180000000000000000');
    assert.equal(parsed.tweets[0].favorite_count, 42);
    assert.equal(parsed.tweets[0].retweet_count, 7);
    assert.equal(
      parsed.tweets[0].url,
      'https://x.com/alex_osint/status/180000000000000000',
    );
  });

  it('detects suspended account pages gracefully', () => {
    assert.throws(
      () =>
        parseTwitterSyndicationHtml(
          '<html><body>Account suspended</body></html>',
          'suspended_user',
        ),
      (err: unknown) => {
        assert.ok(err instanceof TwitterIntelError);
        assert.equal(err.status, 404);
        assert.equal(err.code, 'ACCOUNT_SUSPENDED');
        return true;
      },
    );
  });
});

describe('runTwitterSyndicationIntel, buildTwitterBehaviorPrompt & runBackendTwitterIntel', () => {
  it('sends browser User-Agent and parses syndication HTML response', async () => {
    let capturedUrl = '';
    let capturedUA = '';

    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      const headers = new Headers(init?.headers);
      capturedUA = headers.get('user-agent') ?? '';
      return new Response(buildSampleSyndicationHtml(2), {
        status: 200,
        headers: { 'content-type': 'text/html; charset=utf-8' },
      });
    };

    const res = await runTwitterSyndicationIntel({
      username: '@alex_osint',
      fetchImpl: mockFetch,
    });

    assert.equal(
      capturedUrl,
      'https://syndication.twitter.com/srv/timeline-profile/screen-name/alex_osint',
    );
    assert.equal(capturedUA, TWITTER_USER_AGENT);
    assert.equal(res.tweets.length, 2);
  });

  it('handles HTTP 404, HTTP 429 rate limits, and 504 timeouts gracefully', async () => {
    await assert.rejects(
      () =>
        runTwitterSyndicationIntel({
          username: 'missing_user',
          fetchImpl: async () => new Response('Not Found', { status: 404 }),
        }),
      (err: unknown) => {
        assert.ok(err instanceof TwitterIntelError);
        assert.equal(err.status, 404);
        assert.equal(err.code, 'PROFILE_NOT_FOUND');
        return true;
      },
    );

    await assert.rejects(
      () =>
        runTwitterSyndicationIntel({
          username: 'jack',
          fetchImpl: async () => new Response('Rate limit exceeded', { status: 429 }),
        }),
      (err: unknown) => {
        assert.ok(err instanceof TwitterIntelError);
        assert.equal(err.status, 429);
        assert.equal(err.code, 'TWITTER_RATE_LIMITED');
        return true;
      },
    );

    await assert.rejects(
      () =>
        runTwitterSyndicationIntel({
          username: 'slow_user',
          timeoutMs: 50,
          fetchImpl: async () => {
            const err = new Error('aborted');
            err.name = 'AbortError';
            throw err;
          },
        }),
      (err: unknown) => {
        assert.ok(err instanceof TwitterIntelError);
        assert.equal(err.status, 504);
        assert.equal(err.code, 'UPSTREAM_TIMEOUT');
        return true;
      },
    );
  });

  it('embeds exact behavioral profiling prompt and POSTs { username } to /api/osint/twitter-intel', async () => {
    const parsed = parseTwitterSyndicationHtml(
      buildSampleSyndicationHtml(2),
      'alex_osint',
    );
    const prompt = buildTwitterBehaviorPrompt(parsed);
    assert.ok(prompt.includes(TWITTER_BEHAVIOR_ANALYSIS_PROMPT));
    assert.ok(prompt.includes('@alex_osint'));
    assert.ok(prompt.includes('Security researcher & reverse engineer.'));
    assert.ok(prompt.includes('OSINT research note #1'));

    let capturedPath = '';
    let capturedBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      capturedPath = String(input);
      capturedBody = String(init?.body ?? '');
      return new Response(JSON.stringify(parsed), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };

    const res = await runBackendTwitterIntel({
      username: '@alex_osint',
      fetchImpl: mockFetch,
    });
    assert.equal(capturedPath, '/api/osint/twitter-intel');
    assert.deepEqual(JSON.parse(capturedBody), { username: 'alex_osint' });
    assert.equal(res.profile.username, 'alex_osint');
  });
});

describe('TwitterNode graph wiring', () => {
  it('allows TextNode and IdentityNode to connect directly to TwitterNode', () => {
    const textNode = createOsintNode({
      nodeType: 'textNode',
      index: 1,
      existingNodes: [],
    });
    const identityNode = createOsintNode({
      nodeType: 'identityNode',
      index: 2,
      existingNodes: [textNode],
    });
    const twitterNode = createOsintNode({
      nodeType: 'twitterNode',
      index: 3,
      existingNodes: [textNode, identityNode],
    });
    const reportNode = createOsintNode({
      nodeType: 'reportNode',
      index: 4,
      existingNodes: [textNode, identityNode, twitterNode],
    });

    const nodes = [textNode, identityNode, twitterNode, reportNode];

    assert.equal(
      isValidOsintConnection(
        {
          source: textNode.id,
          target: twitterNode.id,
          sourceHandle: HANDLE_IDS.TEXT_OUT,
          targetHandle: HANDLE_IDS.TWITTER_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: identityNode.id,
          target: twitterNode.id,
          sourceHandle: HANDLE_IDS.IDENTITY_OUT,
          targetHandle: HANDLE_IDS.TWITTER_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: twitterNode.id,
          target: reportNode.id,
          sourceHandle: HANDLE_IDS.TWITTER_OUT,
          targetHandle: HANDLE_IDS.REPORT_IN,
        },
        nodes,
      ),
      true,
    );
  });
});
