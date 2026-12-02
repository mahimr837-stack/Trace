import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  BlueskyIntelError,
  buildBlueskyBehaviorPrompt,
  buildBlueskyPostUrl,
  parseBlueskyAuthorFeedResponse,
  parseBlueskyProfileResponse,
  runBackendBlueskyIntel,
  runBlueskyIntel,
  sanitizeBlueskyHandle,
} from './blueskyIntel';

describe('sanitizeBlueskyHandle', () => {
  it('normalizes @ prefixes, profile URLs, and accepts valid handles & DIDs', () => {
    assert.deepEqual(sanitizeBlueskyHandle('@Jay.Bsky.Team'), {
      valid: true,
      handle: 'jay.bsky.team',
    });
    assert.deepEqual(
      sanitizeBlueskyHandle('https://bsky.app/profile/alice.bsky.social/'),
      { valid: true, handle: 'alice.bsky.social' },
    );
    assert.deepEqual(
      sanitizeBlueskyHandle('did:plc:oky5czdrnfjpqslsw2a5iclo'),
      { valid: true, handle: 'did:plc:oky5czdrnfjpqslsw2a5iclo' },
    );
  });

  it('rejects empty or malformed handles', () => {
    assert.equal(sanitizeBlueskyHandle('').valid, false);
    assert.equal(sanitizeBlueskyHandle('justname').valid, false);
    assert.equal(sanitizeBlueskyHandle('bad handle.bsky.social').valid, false);
    assert.equal(sanitizeBlueskyHandle(null).valid, false);
  });
});

describe('Bluesky profile & author feed JSON parsing', () => {
  it('parses app.bsky.actor.getProfile fields cleanly', () => {
    const profile = parseBlueskyProfileResponse(
      {
        did: 'did:plc:oky5czdrnfjpqslsw2a5iclo',
        handle: 'jay.bsky.team',
        displayName: 'Jay',
        description: 'Building open social protocols.',
        followersCount: 500000,
        followsCount: 3500,
        postsCount: 4100,
        createdAt: '2022-11-17T06:31:40.296Z',
      },
      'jay.bsky.team',
    );

    assert.equal(profile.handle, 'jay.bsky.team');
    assert.equal(profile.displayName, 'Jay');
    assert.equal(profile.description, 'Building open social protocols.');
    assert.equal(profile.followersCount, 500000);
    assert.equal(profile.followsCount, 3500);
    assert.equal(profile.postsCount, 4100);
    assert.equal(profile.profileUrl, 'https://bsky.app/profile/jay.bsky.team');
  });

  it('parses app.bsky.feed.getAuthorFeed posts, replies, and reposts with web URLs', () => {
    const posts = parseBlueskyAuthorFeedResponse({
      feed: [
        {
          post: {
            uri: 'at://did:plc:123/app.bsky.feed.post/abc123',
            author: { handle: 'jay.bsky.team' },
            record: {
              text: 'Hello AT Protocol!',
              createdAt: '2026-11-30T10:00:00.000Z',
            },
          },
        },
        {
          post: {
            uri: 'at://did:plc:123/app.bsky.feed.post/def456',
            author: { handle: 'jay.bsky.team' },
            record: {
              text: 'Great point on federation.',
              createdAt: '2026-11-29T10:00:00.000Z',
              reply: { root: { uri: 'at://x' }, parent: { uri: 'at://y' } },
            },
          },
        },
        {
          post: {
            uri: 'at://did:plc:999/app.bsky.feed.post/xyz789',
            author: { handle: 'alex.bsky.team' },
            record: {
              text: 'atproto docs updated',
              createdAt: '2026-11-28T10:00:00.000Z',
            },
          },
          reason: { $type: 'app.bsky.feed.defs#reasonRepost' },
        },
      ],
    });

    assert.equal(posts.length, 3);
    assert.equal(posts[0].kind, 'post');
    assert.equal(
      posts[0].postUrl,
      buildBlueskyPostUrl(
        'at://did:plc:123/app.bsky.feed.post/abc123',
        'jay.bsky.team',
      ),
    );
    assert.equal(posts[1].kind, 'reply');
    assert.equal(posts[2].kind, 'repost');
    assert.equal(posts[2].authorHandle, 'alex.bsky.team');
  });
});

describe('runBlueskyIntel & buildBlueskyBehaviorPrompt', () => {
  it('fetches profile and author feed in parallel and builds the exact behavioral prompt', async () => {
    const urls: string[] = [];
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      urls.push(url);
      if (url.includes('app.bsky.actor.getProfile')) {
        return new Response(
          JSON.stringify({
            did: 'did:plc:123',
            handle: 'jay.bsky.team',
            displayName: 'Jay',
            description: 'Open social architect',
            followersCount: 1200,
            followsCount: 300,
            postsCount: 55,
            createdAt: '2022-11-17T06:31:40.296Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(
        JSON.stringify({
          feed: [
            {
              post: {
                uri: 'at://did:plc:123/app.bsky.feed.post/p1',
                author: { handle: 'jay.bsky.team' },
                record: {
                  text: 'Shipping federated relays from Seattle.',
                  createdAt: '2026-11-30T15:00:00.000Z',
                },
              },
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const intel = await runBlueskyIntel({
      handle: '@jay.bsky.team',
      fetchImpl: mockFetch,
    });

    assert.equal(urls.length, 2);
    assert.equal(intel.profile.handle, 'jay.bsky.team');
    assert.equal(intel.recentPosts.length, 1);

    const prompt = buildBlueskyBehaviorPrompt(intel);
    assert.ok(
      prompt.startsWith(
        'Based on this Bluesky activity, build a behavioral profile. What are their core interests, technical skill level, and ideological leanings? Note any potential OPSEC failures (e.g., sharing location or personal details).',
      ),
    );
    assert.match(prompt, /Open social architect/);
    assert.match(prompt, /Shipping federated relays from Seattle/);
  });

  it('maps Bluesky HTTP 400 "Profile not found" to 404 PROFILE_NOT_FOUND and aborts to 504', async () => {
    const notFoundFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: 'InvalidRequest',
          message: 'Profile not found',
        }),
        { status: 400, headers: { 'Content-Type': 'application/json' } },
      );

    await assert.rejects(
      () =>
        runBlueskyIntel({
          handle: 'missing-user.bsky.social',
          fetchImpl: notFoundFetch,
        }),
      (err: unknown) =>
        err instanceof BlueskyIntelError &&
        err.status === 404 &&
        err.code === 'PROFILE_NOT_FOUND',
    );

    const abortFetch: typeof fetch = async () => {
      const err = new Error('aborted');
      err.name = 'AbortError';
      throw err;
    };

    await assert.rejects(
      () =>
        runBlueskyIntel({
          handle: 'jay.bsky.team',
          timeoutMs: 1000,
          fetchImpl: abortFetch,
        }),
      (err: unknown) =>
        err instanceof BlueskyIntelError &&
        err.status === 504 &&
        err.code === 'UPSTREAM_TIMEOUT',
    );
  });

  it('POSTs { handle } to /api/osint/bluesky-intel via runBackendBlueskyIntel', async () => {
    let sentUrl = '';
    let sentBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      sentUrl = String(input);
      sentBody = String(init?.body ?? '');
      return new Response(
        JSON.stringify({
          profile: {
            did: 'did:plc:123',
            handle: 'jay.bsky.team',
            displayName: 'Jay',
            description: 'Bio',
            avatar: null,
            followersCount: 10,
            followsCount: 5,
            postsCount: 2,
            createdAt: '2022-11-17T06:31:40.296Z',
            profileUrl: 'https://bsky.app/profile/jay.bsky.team',
          },
          recentPosts: [],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const res = await runBackendBlueskyIntel({
      handle: 'jay.bsky.team',
      fetchImpl: mockFetch,
    });
    assert.equal(sentUrl, '/api/osint/bluesky-intel');
    assert.deepEqual(JSON.parse(sentBody), { handle: 'jay.bsky.team' });
    assert.equal(res.profile.handle, 'jay.bsky.team');
  });
});
