import { createHash } from 'node:crypto';
import * as cheerio from 'cheerio';
import {
  getIdentityResultSiteName,
  isIdentityResultFound,
  type IdentityQueryType,
  type IdentitySearchResultItem,
} from './identitySearch';

export const EXTRACTOR_BROWSER_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36';

export const FACEBOOK_EXTERNAL_HIT_UA =
  'facebookexternalhit/1.1 (+http://facebook.com)';

export interface ExtractedSiteProfile {
  site: string;
  displayName?: string;
  bio?: string;
  location?: string;
  avatarUrl?: string;
  profileUrl: string;
  company?: string;
  blog?: string;
  createdUtc?: number;
  steamId64?: string;
}

export type ExtractorKey =
  | 'github'
  | 'reddit'
  | 'codeforces'
  | 'lichess'
  | 'steam'
  | 'telegram'
  | 'tiktok'
  | 'instagram'
  | 'medium'
  | 'gravatar';

export interface RunExtractorsOptions {
  username: string;
  email?: string;
  queryType?: IdentityQueryType;
  timeoutMs?: number;
  concurrency?: number;
  fetchImpl?: typeof fetch;
}

function cleanText(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.replace(/\s+/g, ' ').trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function cleanUrl(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const decoded = value.replace(/&amp;/gi, '&').trim();
  if (!decoded) return undefined;
  if (decoded.startsWith('//')) {
    return `https:${decoded}`;
  }
  if (/^https?:\/\//i.test(decoded)) {
    return decoded;
  }
  return undefined;
}

function stripHtmlTags(raw: string): string {
  const $ = cheerio.load(`<div>${raw}</div>`);
  return $('div').text().replace(/\s+/g, ' ').trim();
}

export function resolveExtractorKey(siteName: string): ExtractorKey | null {
  const norm = siteName.trim().toLowerCase();
  if (norm === 'github') return 'github';
  if (norm === 'reddit') return 'reddit';
  if (norm === 'codeforces') return 'codeforces';
  if (norm === 'lichess') return 'lichess';
  if (norm === 'steam' || norm === 'steam community (user)') return 'steam';
  if (norm === 'telegram') return 'telegram';
  if (norm === 'tiktok') return 'tiktok';
  if (norm === 'instagram') return 'instagram';
  if (norm === 'medium') return 'medium';
  if (norm === 'gravatar') return 'gravatar';
  return null;
}

export function buildGravatarAvatarUrl(email: string): string {
  const hash = createHash('sha256')
    .update(email.trim().toLowerCase())
    .digest('hex');
  return `https://www.gravatar.com/avatar/${hash}`;
}

export function parseGitHubProfileJson(
  payload: unknown,
  siteName: string,
  fallbackProfileUrl: string,
): ExtractedSiteProfile | null {
  if (!payload || typeof payload !== 'object') return null;
  const data = payload as Record<string, unknown>;
  if (typeof data.message === 'string' && !data.login && !data.id) {
    return null;
  }

  const displayName = cleanText(data.name);
  const bio = cleanText(data.bio);
  const location = cleanText(data.location);
  const avatarUrl = cleanUrl(data.avatar_url);
  const company = cleanText(data.company);
  const blog = cleanText(data.blog);
  const profileUrl = cleanUrl(data.html_url) ?? fallbackProfileUrl;

  if (!displayName && !bio && !location && !avatarUrl && !company && !blog) {
    return null;
  }

  return {
    site: siteName,
    ...(displayName ? { displayName } : {}),
    ...(bio ? { bio } : {}),
    ...(location ? { location } : {}),
    ...(avatarUrl ? { avatarUrl } : {}),
    ...(company ? { company } : {}),
    ...(blog ? { blog } : {}),
    profileUrl,
  };
}

export function parseRedditAboutJson(
  payload: unknown,
  siteName: string,
  fallbackProfileUrl: string,
): ExtractedSiteProfile | null {
  if (!payload || typeof payload !== 'object') return null;
  const root = payload as Record<string, unknown>;
  const data =
    root.data && typeof root.data === 'object'
      ? (root.data as Record<string, unknown>)
      : null;
  if (!data) return null;

  const subreddit =
    data.subreddit && typeof data.subreddit === 'object'
      ? (data.subreddit as Record<string, unknown>)
      : null;

  const displayName =
    cleanText(subreddit?.title) ?? cleanText(data.name);
  const bio = cleanText(subreddit?.public_description);
  const avatarUrl =
    cleanUrl(data.icon_img) ?? cleanUrl(data.snoovatar_img);
  const createdUtc =
    typeof data.created_utc === 'number' && Number.isFinite(data.created_utc)
      ? data.created_utc
      : undefined;

  if (!displayName && !bio && !avatarUrl && createdUtc === undefined) {
    return null;
  }

  return {
    site: siteName,
    ...(displayName ? { displayName } : {}),
    ...(bio ? { bio } : {}),
    ...(avatarUrl ? { avatarUrl } : {}),
    ...(createdUtc !== undefined ? { createdUtc } : {}),
    profileUrl: fallbackProfileUrl,
  };
}

export function parseCodeforcesUserJson(
  payload: unknown,
  siteName: string,
  fallbackProfileUrl: string,
): ExtractedSiteProfile | null {
  if (!payload || typeof payload !== 'object') return null;
  const root = payload as Record<string, unknown>;
  if (root.status !== 'OK' || !Array.isArray(root.result) || root.result.length === 0) {
    return null;
  }
  const user = root.result[0] as Record<string, unknown>;
  if (!user || typeof user !== 'object') return null;

  const firstName = cleanText(user.firstName);
  const lastName = cleanText(user.lastName);
  const fullName = [firstName, lastName].filter(Boolean).join(' ').trim();
  const displayName = fullName || cleanText(user.handle);
  const bio = cleanText(user.organization);
  const city = cleanText(user.city);
  const country = cleanText(user.country);
  const location = [city, country].filter(Boolean).join(', ').trim() || undefined;
  const rawAvatar = cleanUrl(user.titlePhoto) ?? cleanUrl(user.avatar);
  const avatarUrl =
    rawAvatar && !rawAvatar.includes('no-avatar.jpg') && !rawAvatar.includes('no-title.jpg')
      ? rawAvatar
      : undefined;

  if (!displayName && !bio && !location && !avatarUrl) {
    return null;
  }

  return {
    site: siteName,
    ...(displayName ? { displayName } : {}),
    ...(bio ? { bio } : {}),
    ...(location ? { location } : {}),
    ...(avatarUrl ? { avatarUrl } : {}),
    profileUrl: fallbackProfileUrl,
  };
}

export function parseLichessUserJson(
  payload: unknown,
  siteName: string,
  fallbackProfileUrl: string,
): ExtractedSiteProfile | null {
  if (!payload || typeof payload !== 'object') return null;
  const data = payload as Record<string, unknown>;
  const profile =
    data.profile && typeof data.profile === 'object'
      ? (data.profile as Record<string, unknown>)
      : null;

  const displayName =
    cleanText(profile?.realName) ??
    cleanText(
      [cleanText(profile?.firstName), cleanText(profile?.lastName)]
        .filter(Boolean)
        .join(' '),
    ) ??
    cleanText(data.username);
  const bio = cleanText(profile?.bio);
  const location = cleanText(profile?.location) ?? cleanText(profile?.country);
  const profileUrl = cleanUrl(data.url) ?? fallbackProfileUrl;

  if (!displayName && !bio && !location) {
    return null;
  }

  return {
    site: siteName,
    ...(displayName ? { displayName } : {}),
    ...(bio ? { bio } : {}),
    ...(location ? { location } : {}),
    profileUrl,
  };
}

export function parseSteamXml(
  xmlText: string,
  siteName: string,
  fallbackProfileUrl: string,
): ExtractedSiteProfile | null {
  if (!xmlText || !xmlText.trim()) return null;
  const $ = cheerio.load(xmlText, { xmlMode: true });
  if ($('response > error').length > 0) {
    return null;
  }

  const steamId64 = cleanText($('profile > steamID64').first().text());
  const realName = cleanText($('profile > realname').first().text());
  const steamId = cleanText($('profile > steamID').first().text());
  const displayName = realName ?? steamId;
  const location = cleanText($('profile > location').first().text());
  const rawSummary = $('profile > summary').first().text();
  const cleanedSummary = rawSummary ? cleanText(stripHtmlTags(rawSummary)) : undefined;
  const rawAvatar = cleanUrl($('profile > avatarFull').first().text());
  const avatarUrl =
    rawAvatar &&
    !rawAvatar.includes('fef49e7fa7e1997310d705b2a6158ff8dc1cdfeb')
      ? rawAvatar
      : undefined;

  if (!steamId64 && !displayName && !location && !cleanedSummary && !avatarUrl) {
    return null;
  }

  return {
    site: siteName,
    ...(displayName ? { displayName } : {}),
    ...(cleanedSummary ? { bio: cleanedSummary } : {}),
    ...(location ? { location } : {}),
    ...(avatarUrl ? { avatarUrl } : {}),
    ...(steamId64 ? { steamId64 } : {}),
    profileUrl: fallbackProfileUrl,
  };
}

export function parseTelegramHtml(
  htmlText: string,
  siteName: string,
  fallbackProfileUrl: string,
): ExtractedSiteProfile | null {
  if (!htmlText || !htmlText.trim()) return null;
  const $ = cheerio.load(htmlText);

  const displayName = cleanText($('.tgme_page_title').first().text());
  const bio = cleanText($('.tgme_page_description').first().text());
  const rawOgImage = cleanUrl($('meta[property="og:image"]').attr('content'));
  // Exclude Telegram's static site logo returned when no custom user avatar is set
  const avatarUrl =
    rawOgImage && !/telegram\.org\/img\/t_logo/i.test(rawOgImage)
      ? rawOgImage
      : undefined;

  if (!displayName && !bio && !avatarUrl) {
    return null;
  }

  return {
    site: siteName,
    ...(displayName ? { displayName } : {}),
    ...(bio ? { bio } : {}),
    ...(avatarUrl ? { avatarUrl } : {}),
    profileUrl: fallbackProfileUrl,
  };
}

export function parseTikTokOembedJson(
  payload: unknown,
  siteName: string,
  fallbackProfileUrl: string,
): ExtractedSiteProfile | null {
  if (!payload || typeof payload !== 'object') return null;
  const data = payload as Record<string, unknown>;

  const displayName = cleanText(data.author_name) ?? cleanText(data.title);
  const avatarUrl = cleanUrl(data.thumbnail_url);
  const profileUrl = cleanUrl(data.author_url) ?? fallbackProfileUrl;

  if (!displayName && !avatarUrl) {
    return null;
  }

  return {
    site: siteName,
    ...(displayName ? { displayName } : {}),
    ...(avatarUrl ? { avatarUrl } : {}),
    profileUrl,
  };
}

export function parseInstagramHtml(
  htmlText: string,
  siteName: string,
  fallbackProfileUrl: string,
): ExtractedSiteProfile | null {
  if (!htmlText || !htmlText.trim()) return null;
  const $ = cheerio.load(htmlText);

  const ogTitle = cleanText($('meta[property="og:title"]').attr('content'));
  const ogDesc = cleanText(
    $('meta[property="og:description"]').attr('content') ??
      $('meta[name="description"]').attr('content'),
  );
  const rawOgImage = cleanUrl($('meta[property="og:image"]').attr('content'));
  const avatarUrl =
    rawOgImage && !/instagram_logo|static\.cdninstagram\.com\/rsrc\.php/i.test(rawOgImage)
      ? rawOgImage
      : undefined;

  if (!ogTitle && !ogDesc && !avatarUrl) {
    return null;
  }

  return {
    site: siteName,
    ...(ogTitle ? { displayName: ogTitle } : {}),
    ...(ogDesc ? { bio: ogDesc } : {}),
    ...(avatarUrl ? { avatarUrl } : {}),
    profileUrl: fallbackProfileUrl,
  };
}

export function parseMediumHtml(
  htmlText: string,
  siteName: string,
  fallbackProfileUrl: string,
): ExtractedSiteProfile | null {
  if (!htmlText || !htmlText.trim()) return null;
  const $ = cheerio.load(htmlText);

  const ogTitle = cleanText($('meta[property="og:title"]').attr('content'));
  const description = cleanText(
    $('meta[name="description"]').attr('content') ??
      $('meta[property="og:description"]').attr('content'),
  );
  const rawOgImage = cleanUrl($('meta[property="og:image"]').attr('content'));
  const avatarUrl =
    rawOgImage && !/miro\.medium\.com\/.*default/i.test(rawOgImage)
      ? rawOgImage
      : undefined;

  if (!ogTitle && !description && !avatarUrl) {
    return null;
  }

  return {
    site: siteName,
    ...(ogTitle ? { displayName: ogTitle } : {}),
    ...(description ? { bio: description } : {}),
    ...(avatarUrl ? { avatarUrl } : {}),
    profileUrl: fallbackProfileUrl,
  };
}

async function fetchTextWithTimeout(
  url: string,
  options: {
    timeoutMs: number;
    userAgent?: string;
    accept?: string;
    fetchImpl: typeof fetch;
  },
): Promise<string | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs);
  try {
    const res = await options.fetchImpl(url, {
      method: 'GET',
      headers: {
        'User-Agent': options.userAgent ?? EXTRACTOR_BROWSER_UA,
        Accept:
          options.accept ??
          'text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7',
        'Accept-Language': 'en-US,en;q=0.9',
      },
      redirect: 'follow',
      signal: controller.signal,
    });
    if (!res.ok) {
      try {
        void res.body?.cancel?.().catch(() => {});
      } catch {
        // ignore
      }
      return null;
    }
    return await res.text();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchJsonWithTimeout(
  url: string,
  options: {
    timeoutMs: number;
    userAgent?: string;
    fetchImpl: typeof fetch;
  },
): Promise<unknown | null> {
  const raw = await fetchTextWithTimeout(url, {
    ...options,
    accept: 'application/json,text/plain;q=0.8,*/*;q=0.5',
  });
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

/**
 * Extracts structured profile metadata for a single FOUND site if supported.
 * Always enforces a 5s AbortController timeout and returns `null` on failure.
 */
export async function extractProfileForSite(params: {
  siteName: string;
  profileUrl: string;
  username: string;
  email?: string;
  queryType?: IdentityQueryType;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<ExtractedSiteProfile | null> {
  const key = resolveExtractorKey(params.siteName);
  if (!key) return null;

  const timeoutMs = params.timeoutMs ?? 5_000;
  const fetchImpl = params.fetchImpl ?? fetch;
  const u = encodeURIComponent(params.username);

  if (key === 'gravatar') {
    if (params.queryType === 'email' && params.email) {
      return {
        site: params.siteName,
        avatarUrl: buildGravatarAvatarUrl(params.email),
        profileUrl: params.profileUrl,
      };
    }
    return null;
  }

  if (!params.username) return null;

  switch (key) {
    case 'github': {
      const json = await fetchJsonWithTimeout(
        `https://api.github.com/users/${u}`,
        { timeoutMs, fetchImpl },
      );
      return parseGitHubProfileJson(json, params.siteName, params.profileUrl);
    }

    case 'reddit': {
      const json = await fetchJsonWithTimeout(
        `https://www.reddit.com/user/${u}/about.json`,
        { timeoutMs, fetchImpl },
      );
      return parseRedditAboutJson(json, params.siteName, params.profileUrl);
    }

    case 'codeforces': {
      const json = await fetchJsonWithTimeout(
        `https://codeforces.com/api/user.info?handles=${u}`,
        { timeoutMs, fetchImpl },
      );
      return parseCodeforcesUserJson(json, params.siteName, params.profileUrl);
    }

    case 'lichess': {
      const json = await fetchJsonWithTimeout(
        `https://lichess.org/api/user/${u}`,
        { timeoutMs, fetchImpl },
      );
      return parseLichessUserJson(json, params.siteName, params.profileUrl);
    }

    case 'steam': {
      const xml = await fetchTextWithTimeout(
        `https://steamcommunity.com/id/${u}/?xml=1`,
        { timeoutMs, fetchImpl },
      );
      return xml
        ? parseSteamXml(xml, params.siteName, params.profileUrl)
        : null;
    }

    case 'telegram': {
      const html = await fetchTextWithTimeout(`https://t.me/${u}`, {
        timeoutMs,
        fetchImpl,
      });
      return html
        ? parseTelegramHtml(html, params.siteName, params.profileUrl)
        : null;
    }

    case 'tiktok': {
      const oembedUrl = `https://www.tiktok.com/oembed?url=${encodeURIComponent(`https://www.tiktok.com/@${params.username}`)}`;
      const json = await fetchJsonWithTimeout(oembedUrl, {
        timeoutMs,
        fetchImpl,
      });
      return parseTikTokOembedJson(json, params.siteName, params.profileUrl);
    }

    case 'instagram': {
      const html = await fetchTextWithTimeout(
        `https://www.instagram.com/${u}/`,
        {
          timeoutMs,
          userAgent: FACEBOOK_EXTERNAL_HIT_UA,
          fetchImpl,
        },
      );
      return html
        ? parseInstagramHtml(html, params.siteName, params.profileUrl)
        : null;
    }

    case 'medium': {
      const html = await fetchTextWithTimeout(`https://medium.com/@${u}`, {
        timeoutMs,
        fetchImpl,
      });
      return html
        ? parseMediumHtml(html, params.siteName, params.profileUrl)
        : null;
    }
  }
}

/**
 * Runs high-value profile extractors ONLY against FOUND sites with concurrency 10.
 */
export async function extractProfilesForFoundSites(
  results: readonly IdentitySearchResultItem[],
  options: RunExtractorsOptions,
): Promise<ExtractedSiteProfile[]> {
  const timeoutMs = options.timeoutMs ?? 5_000;
  const concurrency = Math.max(1, Math.floor(options.concurrency ?? 10));
  const fetchImpl = options.fetchImpl ?? fetch;

  const eligible = results.filter((item) => {
    if (!isIdentityResultFound(item)) return false;
    return resolveExtractorKey(getIdentityResultSiteName(item)) !== null;
  });

  if (eligible.length === 0) return [];

  const extracted: Array<ExtractedSiteProfile | null> = new Array(
    eligible.length,
  ).fill(null);
  let nextIdx = 0;

  async function worker(): Promise<void> {
    while (true) {
      const idx = nextIdx++;
      if (idx >= eligible.length) break;
      const item = eligible[idx];
      const siteName = getIdentityResultSiteName(item);
      extracted[idx] = await extractProfileForSite({
        siteName,
        profileUrl: item.url,
        username: options.username,
        email: options.email,
        queryType: options.queryType,
        timeoutMs,
        fetchImpl,
      });
    }
  }

  const workerCount = Math.min(concurrency, eligible.length);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));

  return extracted.filter(
    (entry): entry is ExtractedSiteProfile => entry !== null,
  );
}
