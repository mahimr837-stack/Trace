import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import jpegPkg from 'jpeg-js';
import pngPkg from 'pngjs';
import {
  AVATAR_MAX_BYTES,
  fetchAndHashAvatar,
  groupSitesByAvatar,
  hammingDistance64,
  hashAvatarBuffer,
} from './avatarHash';
import {
  computeIdentityCorrelation,
  getSiteClusterCategory,
  getSiteCollisionWeight,
} from './identityCorrelation';
import {
  extractProfileForSite,
  extractProfilesForFoundSites,
  FACEBOOK_EXTERNAL_HIT_UA,
  parseGitHubProfileJson,
  parseRedditAboutJson,
  parseSteamXml,
  parseTelegramHtml,
} from './sherlockExtractors';
import { runSherlockScan, type SherlockSiteConfig } from './sherlockEngine';

const jpegEncode =
  (jpegPkg as unknown as { encode?: typeof jpegPkg.encode }).encode ??
  (
    jpegPkg as unknown as {
      default: { encode: typeof jpegPkg.encode };
    }
  ).default.encode;

const PNGCtor: typeof pngPkg.PNG =
  (pngPkg as unknown as { PNG?: typeof pngPkg.PNG }).PNG ??
  (pngPkg as unknown as { default: { PNG: typeof pngPkg.PNG } }).default.PNG;

function makeSyntheticRgba(
  width: number,
  height: number,
  pixelFn: (x: number, y: number) => [number, number, number, number],
): Buffer {
  const buf = Buffer.alloc(width * height * 4);
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const [r, g, b, a] = pixelFn(x, y);
      const idx = (y * width + x) * 4;
      buf[idx] = r;
      buf[idx + 1] = g;
      buf[idx + 2] = b;
      buf[idx + 3] = a;
    }
  }
  return buf;
}

function encodePng(width: number, height: number, rgba: Buffer): Buffer {
  const png = new PNGCtor({ width, height });
  rgba.copy(png.data);
  return PNGCtor.sync.write(png);
}

function encodeJpeg(
  width: number,
  height: number,
  rgba: Buffer,
  quality = 85,
): Buffer {
  const encoded = jpegEncode({ data: rgba, width, height }, quality);
  return Buffer.from(encoded.data);
}

describe('avatarHash — dHash on synthetic PNG/JPEG buffers & Hamming grouping', () => {
  it('computes matching 64-bit dHashes across PNG and lossy re-encoded JPEG of the same avatar', () => {
    // Left-bright to right-dark radial/diagonal avatar pattern
    const patternFn = (x: number, y: number): [number, number, number, number] => {
      const val = Math.max(
        0,
        Math.min(255, Math.round(240 - (x / 64) * 190 + Math.sin(y * 0.4) * 25)),
      );
      return [val, Math.round(val * 0.8), Math.round(val * 0.5), 255];
    };

    const rgba64 = makeSyntheticRgba(64, 64, patternFn);
    const rgba32 = makeSyntheticRgba(32, 32, (x, y) => patternFn(x * 2, y * 2));

    const pngBuf = encodePng(64, 64, rgba64);
    const jpegReencodedBuf = encodeJpeg(32, 32, rgba32, 75);

    // Distinct opposite horizontal pattern (left-dark to right-bright)
    const oppositeRgba = makeSyntheticRgba(64, 64, (x, y) => {
      const val = Math.max(
        0,
        Math.min(255, Math.round(30 + (x / 64) * 200 - Math.sin(y * 0.4) * 25)),
      );
      return [val, val, val, 255];
    });
    const distinctPngBuf = encodePng(64, 64, oppositeRgba);

    const pngHash = hashAvatarBuffer(pngBuf, 'GitHub');
    const jpgHash = hashAvatarBuffer(jpegReencodedBuf, 'Reddit');
    const distinctHash = hashAvatarBuffer(distinctPngBuf, 'OtherUser');

    assert.equal(pngHash.format, 'png');
    assert.equal(jpgHash.format, 'jpeg');
    assert.ok(pngHash.dHash && pngHash.dHash.length === 16);
    assert.ok(jpgHash.dHash && jpgHash.dHash.length === 16);
    assert.ok(distinctHash.dHash && distinctHash.dHash.length === 16);

    const sameAvatarDist = hammingDistance64(pngHash.dHash!, jpgHash.dHash!);
    const differentAvatarDist = hammingDistance64(
      pngHash.dHash!,
      distinctHash.dHash!,
    );

    assert.ok(
      sameAvatarDist <= 6,
      `Expected resized JPEG re-encode Hamming distance <= 6, got ${sameAvatarDist}`,
    );
    assert.ok(
      differentAvatarDist > 20,
      `Expected distinct avatar Hamming distance > 20, got ${differentAvatarDist}`,
    );
  });

  it('handles WebP fallback gracefully without throwing and enforces 512KB avatar cap', async () => {
    const fakeWebp = Buffer.concat([
      Buffer.from('RIFF', 'ascii'),
      Buffer.alloc(4),
      Buffer.from('WEBP', 'ascii'),
      Buffer.from('VP8 ', 'ascii'),
      Buffer.alloc(16, 0x42),
    ]);
    const webpRes = hashAvatarBuffer(fakeWebp, 'Telegram');
    assert.equal(webpRes.format, 'webp');
    assert.equal(webpRes.dHash, null);
    assert.equal(webpRes.skipReason, 'webp_undecodable');
    assert.equal(webpRes.sha256.length, 64);

    const oversized = await fetchAndHashAvatar({
      site: 'HugeSite',
      avatarUrl: 'https://cdn.example.com/huge.png',
      maxBytes: AVATAR_MAX_BYTES,
      fetchImpl: async () =>
        new Response(Buffer.alloc(AVATAR_MAX_BYTES + 1024), {
          status: 200,
          headers: { 'Content-Type': 'image/png' },
        }),
    });
    assert.equal(oversized.ok, false);
    if (!oversized.ok) {
      assert.equal(oversized.failure.reason, 'exceeds_512kb_cap');
    }
  });

  it('groups sites by exact SHA-256 or dHash Hamming distance <= 6 and separates distance >= 7', () => {
    // 0x0000000000000000 vs 0x000000000000003f -> 6 set bits (Hamming = 6, matches!)
    // 0xffffffffffffffff -> 64 set bits (separate)
    // 0x000000000000007f vs 0x0000000000000000 -> 7 set bits (if isolated, separate)
    const groups = groupSitesByAvatar([
      { site: 'GitHub', sha256: 'sha-1', dHash: '0000000000000000' },
      { site: 'Telegram', sha256: 'sha-2', dHash: '000000000000003f' }, // dist 6 from GitHub
      { site: 'Reddit', sha256: 'sha-exact', dHash: null },
      { site: 'Medium', sha256: 'sha-exact', dHash: null }, // exact SHA match with Reddit
      { site: 'Lichess', sha256: 'sha-other', dHash: 'ffff000000000000' }, // dist 16, isolated
    ]);

    assert.equal(groups.length, 2);
    const siteLists = groups.map((g) => g.sites);
    assert.deepEqual(siteLists, [
      ['GitHub', 'Telegram'],
      ['Medium', 'Reddit'],
    ]);
  });
});

describe('identityCorrelation — collision weights, categories, and linkageScore math', () => {
  it('assigns static weights (3 unique, 2 semi-unique, 1 freeform) and doubles linkageScore on 2+ avatar group', () => {
    assert.equal(getSiteCollisionWeight('GitHub'), 3);
    assert.equal(getSiteCollisionWeight('Twitter'), 3);
    assert.equal(getSiteCollisionWeight('Instagram'), 3);
    assert.equal(getSiteCollisionWeight('Reddit'), 3);
    assert.equal(getSiteCollisionWeight('TikTok'), 3);
    assert.equal(getSiteCollisionWeight('Telegram'), 3);
    assert.equal(getSiteCollisionWeight('YouTube'), 3);

    assert.equal(getSiteCollisionWeight('Steam Community (User)'), 2);
    assert.equal(getSiteCollisionWeight('Behance'), 2);
    assert.equal(getSiteCollisionWeight('DEV Community'), 2);
    assert.equal(getSiteCollisionWeight('Medium'), 2);
    assert.equal(getSiteCollisionWeight('Codeforces'), 2);
    assert.equal(getSiteCollisionWeight('Lichess'), 2);

    assert.equal(getSiteCollisionWeight('Blogger'), 1);
    assert.equal(getSiteCollisionWeight('UnknownNicheForum'), 1);

    assert.equal(getSiteClusterCategory('GitHub'), 'developer');
    assert.equal(getSiteClusterCategory('Codeforces'), 'developer');
    assert.equal(getSiteClusterCategory('Reddit'), 'social');
    assert.equal(getSiteClusterCategory('Steam Community (User)'), 'gaming');

    const mockResults = [
      {
        site: 'GitHub',
        platform: 'GitHub',
        url: 'https://github.com/octocat',
        status: 'FOUND' as const,
      },
      {
        site: 'Codeforces',
        platform: 'Codeforces',
        url: 'https://codeforces.com/profile/octocat',
        status: 'FOUND' as const,
      },
      {
        site: 'Reddit',
        platform: 'Reddit',
        url: 'https://www.reddit.com/user/octocat',
        status: 'FOUND' as const,
      },
      {
        site: 'Twitter',
        platform: 'Twitter',
        url: 'https://x.com/octocat',
        status: 'NOT_FOUND' as const,
      },
    ];

    // Without avatar match: weightedFound = 3 (GitHub) + 2 (Codeforces) + 3 (Reddit) = 8 -> MODERATE
    const withoutAvatar = computeIdentityCorrelation({
      results: mockResults,
      avatarGroups: [],
      extractedProfileCount: 2,
    });
    assert.equal(withoutAvatar.weightedFound, 8);
    assert.equal(withoutAvatar.linkageScore, 8);
    assert.equal(withoutAvatar.linkageLabel, 'MODERATE');
    assert.deepEqual(withoutAvatar.clusters, {
      developer: 2,
      social: 1,
    });
    assert.equal(withoutAvatar.extractedProfileCount, 2);

    // With shared avatar across GitHub + Reddit: linkageScore doubles 8 -> 16 -> STRONG
    const withAvatar = computeIdentityCorrelation({
      results: mockResults,
      avatarGroups: [{ hash: 'a1b2c3d4e5f60718', sites: ['GitHub', 'Reddit'] }],
      extractedProfileCount: 3,
    });
    assert.equal(withAvatar.weightedFound, 8);
    assert.equal(withAvatar.linkageScore, 16);
    assert.equal(withAvatar.linkageLabel, 'STRONG');
  });
});

describe('sherlockExtractors — GitHub, Reddit, Telegram, and Steam parsing', () => {
  it('parses GitHub, Reddit (&amp; avatar URLs), Telegram OpenGraph/HTML, and Steam XML', async () => {
    const gh = parseGitHubProfileJson(
      {
        login: 'octocat',
        name: 'The Octocat',
        bio: 'GitHub mascot',
        company: '@github',
        location: 'San Francisco',
        blog: 'https://github.blog',
        avatar_url: 'https://avatars.githubusercontent.com/u/583231?v=4',
        html_url: 'https://github.com/octocat',
      },
      'GitHub',
      'https://www.github.com/octocat',
    );
    assert.ok(gh);
    assert.equal(gh.displayName, 'The Octocat');
    assert.equal(gh.bio, 'GitHub mascot');
    assert.equal(gh.location, 'San Francisco');
    assert.equal(
      gh.avatarUrl,
      'https://avatars.githubusercontent.com/u/583231?v=4',
    );

    const reddit = parseRedditAboutJson(
      {
        data: {
          name: 'octocat',
          created_utc: 1400000000,
          icon_img:
            'https://styles.redditmedia.com/t5_1/styles/profileIcon.png?width=256&amp;height=256&amp;s=abc',
          subreddit: {
            title: 'Octocat Reddit',
            public_description: 'Open source cat',
          },
        },
      },
      'Reddit',
      'https://www.reddit.com/user/octocat',
    );
    assert.ok(reddit);
    assert.equal(reddit.displayName, 'Octocat Reddit');
    assert.equal(reddit.bio, 'Open source cat');
    assert.equal(
      reddit.avatarUrl,
      'https://styles.redditmedia.com/t5_1/styles/profileIcon.png?width=256&height=256&s=abc',
    );
    assert.equal(reddit.createdUtc, 1400000000);

    const tg = parseTelegramHtml(
      `<html><head><meta property="og:image" content="https://cdn4.cdn-telegram.org/file/userpic.jpg"></head>
       <body><div class="tgme_page_title"><span>Octo Cat</span></div>
       <div class="tgme_page_description">Building developer tools</div></body></html>`,
      'Telegram',
      'https://t.me/octocat',
    );
    assert.ok(tg);
    assert.equal(tg.displayName, 'Octo Cat');
    assert.equal(tg.bio, 'Building developer tools');
    assert.equal(tg.avatarUrl, 'https://cdn4.cdn-telegram.org/file/userpic.jpg');

    const steam = parseSteamXml(
      `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
       <profile>
         <steamID64>76561197960287930</steamID64>
         <steamID><![CDATA[octocat]]></steamID>
         <realname><![CDATA[Octo Cat]]></realname>
         <location><![CDATA[US]]></location>
         <avatarFull><![CDATA[https://avatars.steamstatic.com/custom_full.jpg]]></avatarFull>
         <summary><![CDATA[Hello <b>world</b>]]></summary>
       </profile>`,
      'Steam Community (User)',
      'https://steamcommunity.com/id/octocat/',
    );
    assert.ok(steam);
    assert.equal(steam.displayName, 'Octo Cat');
    assert.equal(steam.location, 'US');
    assert.equal(steam.bio, 'Hello world');
    assert.equal(
      steam.avatarUrl,
      'https://avatars.steamstatic.com/custom_full.jpg',
    );

    // Verify Instagram extractor sends facebookexternalhit/1.1 User-Agent
    let capturedIgUa = '';
    const igProfile = await extractProfileForSite({
      siteName: 'Instagram',
      profileUrl: 'https://instagram.com/octocat',
      username: 'octocat',
      fetchImpl: async (_input, init) => {
        const headers = init?.headers as Record<string, string>;
        capturedIgUa = headers['User-Agent'] ?? '';
        return new Response(
          '<html><head><meta property="og:title" content="Octocat (@octocat)"><meta property="og:image" content="https://scontent.cdninstagram.com/v/avatar.jpg"></head></html>',
          { status: 200 },
        );
      },
    });
    assert.equal(capturedIgUa, FACEBOOK_EXTERNAL_HIT_UA);
    assert.equal(igProfile?.displayName, 'Octocat (@octocat)');

    // Verify extractProfilesForFoundSites skips non-FOUND sites
    let nonFoundFetched = false;
    const batch = await extractProfilesForFoundSites(
      [
        {
          site: 'GitHub',
          platform: 'GitHub',
          url: 'https://github.com/octocat',
          status: 'NOT_FOUND',
        },
      ],
      {
        username: 'octocat',
        fetchImpl: async () => {
          nonFoundFetched = true;
          return new Response('{}', { status: 200 });
        },
      },
    );
    assert.equal(nonFoundFetched, false);
    assert.equal(batch.length, 0);
  });
});

describe('sherlockEngine — STEP 4 blocked retry pass', () => {
  it('retries ONLY facebook.com, instagram.com, reddit.com, and threads.net with facebookexternalhit UA and promotes FOUND recoveries', async () => {
    const sites: Record<string, SherlockSiteConfig> = {
      Reddit: {
        url: 'https://www.reddit.com/user/{}',
        errorType: 'message',
        errorMsg: 'Sorry, nobody on Reddit goes by that name.',
      },
      Instagram: {
        url: 'https://instagram.com/{}',
        urlProbe: 'https://imginn.com/{}',
        errorType: 'status_code',
      },
      Threads: {
        url: 'https://www.threads.net/@{}',
        errorType: 'status_code',
      },
      OtherBlockedSite: {
        url: 'https://9gag.com/u/{}',
        errorType: 'status_code',
      },
    };

    const callLog: Array<{ url: string; ua: string }> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const headers = (init?.headers ?? {}) as Record<string, string>;
      const ua = headers['User-Agent'] ?? '';
      callLog.push({ url, ua });

      // First pass with browser UA: everything returns 403 BLOCKED
      if (ua !== FACEBOOK_EXTERNAL_HIT_UA) {
        return new Response('WAF 403', { status: 403 });
      }

      // Retry pass with facebookexternalhit/1.1:
      // Reddit & Instagram recover to 200 FOUND; Threads stays 403 BLOCKED
      if (url.includes('reddit.com/user/octocat')) {
        return new Response('<html>u/octocat profile</html>', { status: 200 });
      }
      if (url.includes('instagram.com/octocat')) {
        return new Response('<html>@octocat</html>', { status: 200 });
      }
      return new Response('Still blocked', { status: 403 });
    };

    const scan = await runSherlockScan('octocat', {
      sites,
      fetchImpl: mockFetch,
    });

    // OtherBlockedSite (9gag.com) must NEVER be retried (exactly 1 request)
    const nineGagCalls = callLog.filter((c) => c.url.includes('9gag.com'));
    assert.equal(nineGagCalls.length, 1);

    // Instagram first probed imginn.com (403), then retried instagram.com directly with facebookexternalhit
    const igRetryCalls = callLog.filter(
      (c) =>
        c.url === 'https://instagram.com/octocat' &&
        c.ua === FACEBOOK_EXTERNAL_HIT_UA,
    );
    assert.equal(igRetryCalls.length, 1);

    assert.equal(scan.summary.found, 2);
    assert.equal(scan.summary.blocked, 2);

    const byName = Object.fromEntries(scan.results.map((r) => [r.site, r]));
    assert.equal(byName.Reddit.status, 'FOUND');
    assert.equal(byName.Instagram.status, 'FOUND');
    assert.equal(byName.Threads.status, 'BLOCKED');
    assert.equal(byName.OtherBlockedSite.status, 'BLOCKED');
  });
});
