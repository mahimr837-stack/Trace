export interface TwitterProfileInfo {
  username: string;
  name: string | null;
  description: string | null;
  followers_count: number | null;
  location?: string | null;
}

export interface TwitterTweetItem {
  id: string;
  full_text: string;
  created_at: string;
  favorite_count: number;
  retweet_count: number;
  url: string;
}

export interface TwitterIntelResult {
  profile: TwitterProfileInfo;
  tweets: TwitterTweetItem[];
}

export const TWITTER_SYNDICATION_BASE =
  'https://syndication.twitter.com/srv/timeline-profile/screen-name';
export const TWITTER_INTEL_ENDPOINT = '/api/osint/twitter-intel';
export const MAX_TWITTER_TWEETS = 10;
export const TWITTER_USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';

export const TWITTER_BEHAVIOR_ANALYSIS_PROMPT =
  "Based on these recent tweets, build a behavioral profile. What are the user's core interests, technical skill level, and ideological leanings? Note any potential OPSEC failures (e.g., sharing location, personal details, or timezone leaks from their posting times).";

export class TwitterIntelError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'TwitterIntelError';
    this.status = status;
    this.code = code;
  }
}

const TWITTER_HANDLE_RE = /^[a-zA-Z0-9_]{1,15}$/;

export function sanitizeTwitterUsername(
  rawUsername: unknown,
): { valid: true; username: string } | { valid: false; error: string } {
  let cleaned = typeof rawUsername === 'string' ? rawUsername.trim() : '';

  if (!cleaned) {
    return {
      valid: false,
      error: 'Enter an X / Twitter username (e.g., jack or @jack).',
    };
  }

  // Handle pasted x.com / twitter.com profile URLs
  const urlMatch = cleaned.match(
    /^https?:\/\/(?:www\.|mobile\.)?(?:twitter\.com|x\.com)\/([a-zA-Z0-9_]{1,15})(?:[/?#]|$)/i,
  );
  if (urlMatch?.[1]) {
    cleaned = urlMatch[1];
  } else {
    cleaned = cleaned.replace(/^@+/, '').trim();
  }

  if (!TWITTER_HANDLE_RE.test(cleaned)) {
    return {
      valid: false,
      error:
        'Invalid X / Twitter username. Handles must be 1–15 letters, numbers, or underscores.',
    };
  }

  return { valid: true, username: cleaned };
}

export function buildTwitterSyndicationUrl(username: string): string {
  return `${TWITTER_SYNDICATION_BASE}/${encodeURIComponent(username.trim())}`;
}

/**
 * Extracts and parses the JSON payload inside `<script id="__NEXT_DATA__" type="application/json">...</script>`.
 */
export function extractNextDataJsonFromHtml(html: string): unknown | null {
  if (!html || typeof html !== 'string') return null;

  const scriptRegex =
    /<script\b[^>]*\bid\s*=\s*["']__NEXT_DATA__["'][^>]*>([\s\S]*?)<\/script>/i;
  const match = html.match(scriptRegex);
  if (!match?.[1]) return null;

  const rawJson = match[1].trim();
  if (!rawJson) return null;

  try {
    return JSON.parse(rawJson) as unknown;
  } catch {
    return null;
  }
}

function cleanString(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function toSafeCount(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0
    ? Math.floor(value)
    : 0;
}

function toNullableCount(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0
    ? Math.floor(value)
    : null;
}

function extractUserProfileFields(
  userObj: unknown,
  fallbackUsername: string,
): TwitterProfileInfo | null {
  if (!userObj || typeof userObj !== 'object') return null;
  const u = userObj as Record<string, unknown>;
  const screenName = cleanString(u.screen_name) ?? fallbackUsername;
  const name = cleanString(u.name);
  const description = cleanString(u.description);
  const followers_count = toNullableCount(u.followers_count);
  const location = cleanString(u.location);

  if (!name && !description && followers_count === null) {
    return null;
  }

  return {
    username: screenName,
    name,
    description,
    followers_count,
    ...(location ? { location } : {}),
  };
}

/**
 * Parses the HTML returned by Twitter's public Syndication timeline endpoint,
 * extracting profile details and up to `limit` (default 10) recent tweets.
 */
export function parseTwitterSyndicationHtml(
  html: string,
  fallbackUsername: string,
  limit = MAX_TWITTER_TWEETS,
): TwitterIntelResult {
  const nextData = extractNextDataJsonFromHtml(html);

  if (!nextData || typeof nextData !== 'object') {
    if (/\baccount\s+suspended\b/i.test(html)) {
      throw new TwitterIntelError(
        `Account "@${fallbackUsername}" is suspended.`,
        404,
        'ACCOUNT_SUSPENDED',
      );
    }
    throw new TwitterIntelError(
      'Unable to parse X / Twitter timeline data from syndication response.',
      502,
      'INVALID_SYNDICATION_HTML',
    );
  }

  const root = nextData as {
    props?: {
      pageProps?: {
        user?: unknown;
        profile?: unknown;
        contextProvider?: { hasResults?: unknown; user?: unknown };
        timeline?: { entries?: unknown };
        entries?: unknown;
      };
    };
  };

  const pageProps = root.props?.pageProps ?? {};
  const rawEntries = Array.isArray(pageProps.timeline?.entries)
    ? pageProps.timeline.entries
    : Array.isArray(pageProps.entries)
      ? pageProps.entries
      : [];

  let profile: TwitterProfileInfo | null =
    extractUserProfileFields(pageProps.user, fallbackUsername) ??
    extractUserProfileFields(pageProps.profile, fallbackUsername) ??
    extractUserProfileFields(pageProps.contextProvider?.user, fallbackUsername);

  const tweets: TwitterTweetItem[] = [];
  const seenIds = new Set<string>();
  const targetLower = fallbackUsername.toLowerCase();
  let fallbackTweetUser: TwitterProfileInfo | null = null;

  for (const entry of rawEntries) {
    if (!entry || typeof entry !== 'object') continue;
    const e = entry as Record<string, unknown>;
    const content =
      e.content && typeof e.content === 'object'
        ? (e.content as Record<string, unknown>)
        : null;
    const rawTweet =
      (content?.tweet && typeof content.tweet === 'object'
        ? content.tweet
        : null) ??
      (e.tweet && typeof e.tweet === 'object' ? e.tweet : null);

    if (!rawTweet || typeof rawTweet !== 'object') continue;
    const t = rawTweet as Record<string, unknown>;

    // Extract profile from tweet user (preferring exact username match over retweeted author)
    if (!profile && t.user && typeof t.user === 'object') {
      const tweetUser = t.user as Record<string, unknown>;
      const tweetScreenName = cleanString(tweetUser.screen_name);
      const parsedUser = extractUserProfileFields(tweetUser, fallbackUsername);
      if (parsedUser) {
        if (tweetScreenName && tweetScreenName.toLowerCase() === targetLower) {
          profile = parsedUser;
        } else if (!fallbackTweetUser) {
          fallbackTweetUser = parsedUser;
        }
      }
    }

    if (tweets.length >= limit) continue;

    const id =
      cleanString(t.id_str) ??
      (typeof t.id === 'string' || typeof t.id === 'number'
        ? String(t.id)
        : '');
    const fullText = cleanString(t.full_text) ?? cleanString(t.text);
    if (!fullText) continue;

    const dedupeKey = id || fullText;
    if (seenIds.has(dedupeKey)) continue;
    seenIds.add(dedupeKey);

    const createdAt = cleanString(t.created_at) ?? 'Unknown';
    const favoriteCount = toSafeCount(t.favorite_count);
    const retweetCount = toSafeCount(t.retweet_count);
    const tweetAuthor =
      t.user && typeof t.user === 'object'
        ? cleanString((t.user as Record<string, unknown>).screen_name) ??
          fallbackUsername
        : fallbackUsername;

    tweets.push({
      id: id || `tweet-${tweets.length + 1}`,
      full_text: fullText,
      created_at: createdAt,
      favorite_count: favoriteCount,
      retweet_count: retweetCount,
      url: id
        ? `https://x.com/${encodeURIComponent(tweetAuthor)}/status/${encodeURIComponent(id)}`
        : `https://x.com/${encodeURIComponent(tweetAuthor)}`,
    });
  }

  if (!profile) {
    profile = fallbackTweetUser ?? {
      username: fallbackUsername,
      name: null,
      description: null,
      followers_count: null,
    };
  }

  return {
    profile,
    tweets,
  };
}

/**
 * Fetches an X/Twitter user's public timeline via Twitter's Syndication endpoint.
 */
export async function runTwitterSyndicationIntel(params: {
  username: string;
  timeoutMs?: number;
  limit?: number;
  fetchImpl?: typeof fetch;
}): Promise<TwitterIntelResult> {
  const sanitized = sanitizeTwitterUsername(params.username);
  if (!sanitized.valid) {
    throw new TwitterIntelError(sanitized.error, 400, 'INVALID_USERNAME');
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const timeoutMs = params.timeoutMs ?? 10_000;
  const limit = params.limit ?? MAX_TWITTER_TWEETS;
  const url = buildTwitterSyndicationUrl(sanitized.username);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetchFn(url, {
      method: 'GET',
      headers: {
        'User-Agent': TWITTER_USER_AGENT,
        Accept:
          'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
      },
      signal: controller.signal,
    });

    if (response.status === 404) {
      throw new TwitterIntelError(
        `X / Twitter profile "@${sanitized.username}" not found or suspended.`,
        404,
        'PROFILE_NOT_FOUND',
      );
    }

    if (response.status === 429) {
      throw new TwitterIntelError(
        'X / Twitter Syndication API rate limit reached (HTTP 429). Wait briefly and try again.',
        429,
        'TWITTER_RATE_LIMITED',
      );
    }

    if (!response.ok) {
      throw new TwitterIntelError(
        `X / Twitter Syndication API returned HTTP ${response.status}.`,
        response.status >= 500 ? 502 : response.status,
        'UPSTREAM_ERROR',
      );
    }

    const html = await response.text();
    if (!html.trim()) {
      throw new TwitterIntelError(
        `Empty response returned for "@${sanitized.username}".`,
        404,
        'PROFILE_NOT_FOUND',
      );
    }

    return parseTwitterSyndicationHtml(html, sanitized.username, limit);
  } catch (error) {
    if (error instanceof TwitterIntelError) {
      throw error;
    }
    if (error instanceof Error && error.name === 'AbortError') {
      throw new TwitterIntelError(
        `X / Twitter syndication request timed out after ${timeoutMs}ms.`,
        504,
        'UPSTREAM_TIMEOUT',
      );
    }
    throw new TwitterIntelError(
      error instanceof Error
        ? error.message
        : 'X / Twitter intelligence lookup failed.',
      502,
      'UPSTREAM_FETCH_FAILED',
    );
  } finally {
    clearTimeout(timer);
  }
}

export function formatTwitterCount(count: number | null | undefined): string {
  if (typeof count !== 'number' || !Number.isFinite(count)) return 'N/A';
  if (count >= 1_000_000) return `${(count / 1_000_000).toFixed(1)}M`;
  if (count >= 1_000) return `${(count / 1_000).toFixed(1)}k`;
  return String(count);
}

/**
 * Builds the LLM behavioral profiling prompt from profile bio and recent tweets.
 */
export function buildTwitterBehaviorPrompt(result: TwitterIntelResult): string {
  const lines = [
    TWITTER_BEHAVIOR_ANALYSIS_PROMPT,
    '',
    'X / Twitter Profile Summary:',
    `- Handle: @${result.profile.username}`,
    `- Display Name: ${result.profile.name ?? 'Unknown'}`,
    `- Bio: ${result.profile.description ?? 'None'}`,
    `- Followers: ${result.profile.followers_count ?? 'Unknown'}`,
    ...(result.profile.location ? [`- Location: ${result.profile.location}`] : []),
    '',
    `Recent Tweets (${result.tweets.length}):`,
  ];

  if (result.tweets.length === 0) {
    lines.push('- No public tweets returned.');
  } else {
    for (const [idx, tweet] of result.tweets.entries()) {
      lines.push(
        `${idx + 1}. [${tweet.created_at}] (Likes: ${tweet.favorite_count}, RTs: ${tweet.retweet_count})`,
        `   ${tweet.full_text}`,
      );
    }
  }

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/twitter-intel`.
 */
export async function runBackendTwitterIntel(params: {
  username: string;
  fetchImpl?: typeof fetch;
}): Promise<TwitterIntelResult> {
  const sanitized = sanitizeTwitterUsername(params.username);
  if (!sanitized.valid) {
    throw new Error(sanitized.error);
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const response = await fetchFn(TWITTER_INTEL_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: sanitized.username }),
  });

  const payload = (await response.json().catch(() => null)) as
    | TwitterIntelResult
    | { error?: string }
    | null;

  if (!response.ok) {
    const message =
      payload && 'error' in payload && typeof payload.error === 'string'
        ? payload.error
        : `X / Twitter lookup failed (HTTP ${response.status}).`;
    throw new Error(message);
  }

  if (
    !payload ||
    typeof payload !== 'object' ||
    !('profile' in payload) ||
    !Array.isArray((payload as TwitterIntelResult).tweets)
  ) {
    throw new Error('Server returned an invalid Twitter intelligence response.');
  }

  return payload as TwitterIntelResult;
}
