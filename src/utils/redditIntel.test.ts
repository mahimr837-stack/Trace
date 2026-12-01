import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  aggregateSubreddits,
  buildRedditBehaviorPrompt,
  formatAccountAge,
  parseRedditAboutResponse,
  parseRedditListingChildren,
  REDDIT_USER_AGENT,
  RedditIntelError,
  runBackendRedditIntel,
  runRedditIntel,
  sanitizeRedditUsername,
} from './redditIntel';

describe('sanitizeRedditUsername & formatAccountAge', () => {
  it('strips u/ prefixes and profile URLs and validates length/charset', () => {
    assert.deepEqual(sanitizeRedditUsername('u/spez'), {
      valid: true,
      username: 'spez',
    });
    assert.deepEqual(
      sanitizeRedditUsername('https://www.reddit.com/user/Trace_Agent-1/'),
      { valid: true, username: 'Trace_Agent-1' },
    );
    assert.equal(sanitizeRedditUsername('ab').valid, false);
    assert.equal(sanitizeRedditUsername('bad user!').valid, false);
    assert.equal(sanitizeRedditUsername('').valid, false);
  });

  it('formats account age accurately', () => {
    const nowMs = Date.UTC(2026, 11, 1);
    const twoYearsAgo = Math.floor(nowMs / 1000) - (365 * 2 + 65) * 86_400;
    assert.equal(formatAccountAge(twoYearsAgo, nowMs), '2y 2m');
    assert.equal(formatAccountAge(null, nowMs), 'Unknown');
  });
});

describe('Reddit JSON parsing & subreddit aggregation', () => {
  it('parses about.json stats, comments.json, and submitted.json and aggregates subreddits', () => {
    const nowMs = Date.UTC(2026, 11, 1);
    const createdUtc = Math.floor(nowMs / 1000) - 400 * 86_400;

    const profile = parseRedditAboutResponse(
      {
        data: {
          name: 'osint_analyst',
          created_utc: createdUtc,
          link_karma: 1200,
          comment_karma: 4500,
          has_verified_email: true,
          is_mod: false,
          is_gold: false,
        },
      },
      'osint_analyst',
      nowMs,
    );

    assert.equal(profile.username, 'osint_analyst');
    assert.equal(profile.linkKarma, 1200);
    assert.equal(profile.commentKarma, 4500);
    assert.equal(profile.hasVerifiedEmail, true);
    assert.equal(profile.accountAge, '1y 1m');

    const comments = parseRedditListingChildren(
      {
        data: {
          children: [
            {
              data: {
                id: 'c1',
                subreddit: 'netsec',
                body: 'Check the ASN allocation on RDAP first.',
                score: 14,
                created_utc: 1700000300,
                permalink: '/r/netsec/comments/abc/c1',
              },
            },
            {
              data: {
                id: 'c2',
                subreddit: 'Netsec',
                body: 'Also pivot through crt.sh logs.',
                score: 9,
                created_utc: 1700000200,
                permalink: '/r/netsec/comments/abc/c2',
              },
            },
            {
              data: {
                id: 'c3',
                subreddit: 'OSINT',
                body: 'Nominatim requires a custom User-Agent.',
                score: 21,
                created_utc: 1700000100,
                permalink: '/r/OSINT/comments/def/c3',
              },
            },
          ],
        },
      },
      'comment',
    );

    const posts = parseRedditListingChildren(
      {
        data: {
          children: [
            {
              data: {
                id: 'p1',
                subreddit: 'netsec',
                title: 'New BGP hijacking writeup',
                selftext: 'Full breakdown of route leaks.',
                score: 120,
                created_utc: 1700000400,
                permalink: '/r/netsec/comments/p1/bgp',
              },
            },
          ],
        },
      },
      'post',
    );

    const combined = [...posts, ...comments];
    const top = aggregateSubreddits(combined);
    assert.deepEqual(top, [
      { subreddit: 'netsec', count: 3, posts: 1, comments: 2 },
      { subreddit: 'OSINT', count: 1, posts: 0, comments: 1 },
    ]);
  });

  it('throws 404 on suspended or missing Reddit accounts', () => {
    assert.throws(
      () => parseRedditAboutResponse({ error: 404 }, 'ghost_user'),
      (err: unknown) =>
        err instanceof RedditIntelError &&
        err.status === 404 &&
        err.code === 'USER_NOT_FOUND',
    );
    assert.throws(
      () => parseRedditAboutResponse({ data: { is_suspended: true } }, 'banned'),
      (err: unknown) =>
        err instanceof RedditIntelError &&
        err.status === 404 &&
        err.code === 'USER_SUSPENDED',
    );
  });
});

describe('runRedditIntel & buildRedditBehaviorPrompt', () => {
  it('fetches about/comments/submitted with User-Agent and builds exact behavioral prompt', async () => {
    const requestedUrls: string[] = [];
    const seenUserAgents = new Set<string>();

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      requestedUrls.push(url);
      const headers = (init?.headers ?? {}) as Record<string, string>;
      if (headers['User-Agent']) seenUserAgents.add(headers['User-Agent']);

      if (url.includes('/about.json')) {
        return new Response(
          JSON.stringify({
            data: {
              name: 'spez',
              created_utc: 1118030400,
              link_karma: 100000,
              comment_karma: 800000,
              has_verified_email: true,
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/comments.json')) {
        return new Response(
          JSON.stringify({
            data: {
              children: [
                {
                  data: {
                    id: 'c1',
                    subreddit: 'announcements',
                    body: 'Thanks everyone for the feedback.',
                    score: 50,
                    created_utc: 1700000100,
                    permalink: '/r/announcements/comments/1/c1',
                  },
                },
              ],
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(
        JSON.stringify({
          data: {
            children: [
              {
                data: {
                  id: 'p1',
                  subreddit: 'announcements',
                  title: 'Platform update',
                  score: 500,
                  created_utc: 1700000500,
                  permalink: '/r/announcements/comments/p1/update',
                },
              },
            ],
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const intel = await runRedditIntel({
      username: 'u/spez',
      fetchImpl: mockFetch,
    });

    assert.equal(requestedUrls.length, 3);
    assert.ok(seenUserAgents.has(REDDIT_USER_AGENT));
    assert.equal(intel.profile.username, 'spez');
    assert.equal(intel.topSubreddits[0].subreddit, 'announcements');
    assert.equal(intel.topSubreddits[0].count, 2);
    assert.equal(intel.recentActivity[0].kind, 'post');

    const prompt = buildRedditBehaviorPrompt(intel);
    assert.ok(
      prompt.startsWith(
        'Based on this Reddit activity, build a behavioral profile. What are their interests, technical skill level, ideological leanings, and active times? Note any potential OPSEC failures (e.g., sharing location, personal details, or timezone leaks).',
      ),
    );
    assert.match(prompt, /r\/announcements/);
    assert.match(prompt, /Platform update/);
  });

  it('handles Reddit 403 WAF HTML blocks and 429 rate limits gracefully', async () => {
    const wafFetch: typeof fetch = async () =>
      new Response('<html>Blocked by network security</html>', {
        status: 403,
        headers: { 'Content-Type': 'text/html' },
      });

    await assert.rejects(
      () => runRedditIntel({ username: 'spez', fetchImpl: wafFetch }),
      (err: unknown) =>
        err instanceof RedditIntelError &&
        err.status === 403 &&
        err.code === 'REDDIT_WAF_BLOCKED',
    );

    const rateLimitFetch: typeof fetch = async () =>
      new Response('{}', { status: 429 });

    await assert.rejects(
      () => runRedditIntel({ username: 'spez', fetchImpl: rateLimitFetch }),
      (err: unknown) =>
        err instanceof RedditIntelError &&
        err.status === 429 &&
        err.code === 'REDDIT_RATE_LIMITED',
    );
  });

  it('POSTs { username } to /api/osint/reddit-intel via runBackendRedditIntel', async () => {
    let sentUrl = '';
    let sentBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      sentUrl = String(input);
      sentBody = String(init?.body ?? '');
      return new Response(
        JSON.stringify({
          profile: {
            username: 'spez',
            createdUtc: 1118030400,
            createdIso: '2005-06-06T04:00:00.000Z',
            accountAge: '21y',
            linkKarma: 100,
            commentKarma: 200,
            totalKarma: 300,
            hasVerifiedEmail: true,
            isMod: true,
            isGold: false,
            profileUrl: 'https://www.reddit.com/user/spez',
          },
          topSubreddits: [],
          recentActivity: [],
          activitySummary: { postsAnalyzed: 0, commentsAnalyzed: 0 },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const res = await runBackendRedditIntel({
      username: 'spez',
      fetchImpl: mockFetch,
    });
    assert.equal(sentUrl, '/api/osint/reddit-intel');
    assert.deepEqual(JSON.parse(sentBody), { username: 'spez' });
    assert.equal(res.profile.username, 'spez');
  });
});
