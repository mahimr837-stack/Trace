export const BLUESKY_PUBLIC_API_BASE = 'https://public.api.bsky.app/xrpc';
export const BLUESKY_APP_BASE = 'https://bsky.app';
export const BLUESKY_USER_AGENT = 'Traceboard-OSINT/1.0';

export interface BlueskyProfileStats {
  did: string;
  handle: string;
  displayName: string;
  description: string;
  avatar: string | null;
  followersCount: number;
  followsCount: number;
  postsCount: number;
  createdAt: string | null;
  profileUrl: string;
}

export interface BlueskyPostItem {
  uri: string;
  text: string;
  createdAt: string;
  kind: 'post' | 'reply' | 'repost';
  authorHandle: string;
  postUrl: string;
}

export interface BlueskyIntelResult {
  profile: BlueskyProfileStats;
  recentPosts: BlueskyPostItem[];
  warnings?: string[];
}

export class BlueskyIntelError extends Error {
  status: number;
  code: string;
  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'BlueskyIntelError';
    this.status = status;
    this.code = code;
  }
}

const ATPROTO_HANDLE_PATTERN =
  /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z][a-zA-Z0-9-]{0,61}[a-zA-Z0-9]$/;
const ATPROTO_DID_PATTERN = /^did:[a-z]+:[a-zA-Z0-9._:%-]+$/;

export function sanitizeBlueskyHandle(
  rawHandle: unknown,
): { valid: true; handle: string } | { valid: false; error: string } {
  if (typeof rawHandle !== 'string') {
    return {
      valid: false,
      error: 'Enter a Bluesky handle (e.g., jay.bsky.team).',
    };
  }

  const cleaned = rawHandle
    .trim()
    .replace(/^https?:\/\/bsky\.app\/profile\//i, '')
    .replace(/^@/, '')
    .replace(/\/.*$/, '')
    .trim()
    .toLowerCase();

  if (!cleaned) {
    return {
      valid: false,
      error: 'Enter a Bluesky handle (e.g., jay.bsky.team).',
    };
  }

  if (
    cleaned.length > 253 ||
    (!ATPROTO_HANDLE_PATTERN.test(cleaned) && !ATPROTO_DID_PATTERN.test(cleaned))
  ) {
    return {
      valid: false,
      error:
        'Invalid Bluesky handle. Expected a domain-style handle (e.g., jay.bsky.team or user.bsky.social) or AT Protocol DID.',
    };
  }

  return { valid: true, handle: cleaned };
}

function cleanStr(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

function cleanNum(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : 0;
}

export function buildBlueskyPostUrl(uri: string, authorHandle: string): string {
  const parts = uri.split('/');
  const rkey = parts[parts.length - 1] || '';
  if (authorHandle && rkey) {
    return `${BLUESKY_APP_BASE}/profile/${encodeURIComponent(authorHandle)}/post/${encodeURIComponent(rkey)}`;
  }
  return authorHandle
    ? `${BLUESKY_APP_BASE}/profile/${encodeURIComponent(authorHandle)}`
    : BLUESKY_APP_BASE;
}

export function parseBlueskyProfileResponse(
  json: unknown,
  fallbackHandle: string,
): BlueskyProfileStats {
  if (!json || typeof json !== 'object') {
    throw new BlueskyIntelError(
      'Invalid profile JSON received from Bluesky public API.',
      502,
      'UPSTREAM_INVALID_JSON',
    );
  }

  const record = json as Record<string, unknown>;
  const handle = cleanStr(record.handle) || fallbackHandle;
  const did = cleanStr(record.did);
  if (!did && !cleanStr(record.handle)) {
    throw new BlueskyIntelError(
      `Bluesky profile "${fallbackHandle}" was not found.`,
      404,
      'PROFILE_NOT_FOUND',
    );
  }

  const displayName = cleanStr(record.displayName) || handle;
  const description = cleanStr(record.description);
  const avatar = cleanStr(record.avatar) || null;
  const createdAt = cleanStr(record.createdAt) || null;

  return {
    did,
    handle,
    displayName,
    description,
    avatar,
    followersCount: cleanNum(record.followersCount),
    followsCount: cleanNum(record.followsCount),
    postsCount: cleanNum(record.postsCount),
    createdAt,
    profileUrl: `${BLUESKY_APP_BASE}/profile/${encodeURIComponent(handle)}`,
  };
}

export function parseBlueskyAuthorFeedResponse(
  json: unknown,
  limit = 25,
): BlueskyPostItem[] {
  if (!json || typeof json !== 'object') return [];
  const feed = (json as { feed?: unknown }).feed;
  if (!Array.isArray(feed)) return [];

  const posts: BlueskyPostItem[] = [];
  for (const entry of feed) {
    if (!entry || typeof entry !== 'object') continue;
    const item = entry as {
      post?: {
        uri?: unknown;
        indexedAt?: unknown;
        author?: { handle?: unknown };
        record?: { text?: unknown; createdAt?: unknown; reply?: unknown };
      };
      reason?: { $type?: unknown };
    };

    const post = item.post;
    if (!post || typeof post !== 'object') continue;

    const text = cleanStr(post.record?.text);
    const uri = cleanStr(post.uri);
    if (!uri && !text) continue;

    const authorHandle = cleanStr(post.author?.handle);
    const createdAt =
      cleanStr(post.record?.createdAt) || cleanStr(post.indexedAt);
    const isRepost =
      typeof item.reason?.$type === 'string' &&
      item.reason.$type.toLowerCase().includes('repost');
    const isReply = Boolean(post.record?.reply);
    const kind: BlueskyPostItem['kind'] = isRepost
      ? 'repost'
      : isReply
        ? 'reply'
        : 'post';

    posts.push({
      uri: uri || `post-${posts.length}`,
      text: text || '(Media / embed post)',
      createdAt,
      kind,
      authorHandle,
      postUrl: buildBlueskyPostUrl(uri, authorHandle),
    });

    if (posts.length >= limit) break;
  }

  return posts;
}

async function fetchBlueskyXrpc(params: {
  url: string;
  handle: string;
  timeoutMs: number;
  fetchImpl: typeof fetch;
}): Promise<unknown> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), params.timeoutMs);

  let res: Response;
  try {
    res = await params.fetchImpl(params.url, {
      method: 'GET',
      headers: {
        'User-Agent': BLUESKY_USER_AGENT,
        Accept: 'application/json',
      },
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new BlueskyIntelError(
      isAbort
        ? `Bluesky API timed out after ${Math.round(params.timeoutMs / 1000)}s.`
        : 'Network error contacting Bluesky public API.',
      504,
      isAbort ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_NETWORK_ERROR',
    );
  } finally {
    clearTimeout(timer);
  }

  const rawText = await res.text().catch(() => '');
  let json: unknown = null;
  if (rawText.trim()) {
    try {
      json = JSON.parse(rawText);
    } catch {
      json = null;
    }
  }

  const apiMessage =
    json &&
    typeof json === 'object' &&
    typeof (json as { message?: unknown }).message === 'string'
      ? (json as { message: string }).message
      : '';

  if (res.status === 404) {
    throw new BlueskyIntelError(
      `Bluesky profile "${params.handle}" was not found.`,
      404,
      'PROFILE_NOT_FOUND',
    );
  }

  if (res.status === 400) {
    if (
      /profile not found|actor not found|unable to resolve handle/i.test(
        apiMessage,
      )
    ) {
      throw new BlueskyIntelError(
        `Bluesky profile "${params.handle}" was not found.`,
        404,
        'PROFILE_NOT_FOUND',
      );
    }
    throw new BlueskyIntelError(
      apiMessage || `Invalid Bluesky handle "${params.handle}".`,
      400,
      'INVALID_HANDLE',
    );
  }

  if (res.status === 429) {
    throw new BlueskyIntelError(
      'Bluesky public API rate limit reached. Wait briefly and retry.',
      429,
      'BLUESKY_RATE_LIMITED',
    );
  }

  if (!res.ok) {
    throw new BlueskyIntelError(
      `Bluesky API returned HTTP ${res.status}${apiMessage ? `: ${apiMessage}` : ''}.`,
      502,
      'UPSTREAM_ERROR',
    );
  }

  return json;
}

export async function runBlueskyIntel(params: {
  handle: unknown;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<BlueskyIntelResult> {
  const { handle, timeoutMs = 10_000, fetchImpl = fetch } = params;

  const sanitized = sanitizeBlueskyHandle(handle);
  if (!sanitized.valid) {
    throw new BlueskyIntelError(sanitized.error, 400, 'INVALID_HANDLE');
  }

  const actor = encodeURIComponent(sanitized.handle);
  const profileUrl = `${BLUESKY_PUBLIC_API_BASE}/app.bsky.actor.getProfile?actor=${actor}`;
  const feedUrl = `${BLUESKY_PUBLIC_API_BASE}/app.bsky.feed.getAuthorFeed?actor=${actor}&limit=50`;

  const [profileSettled, feedSettled] = await Promise.allSettled([
    fetchBlueskyXrpc({
      url: profileUrl,
      handle: sanitized.handle,
      timeoutMs,
      fetchImpl,
    }),
    fetchBlueskyXrpc({
      url: feedUrl,
      handle: sanitized.handle,
      timeoutMs,
      fetchImpl,
    }),
  ]);

  if (profileSettled.status === 'rejected') {
    throw profileSettled.reason;
  }

  const profile = parseBlueskyProfileResponse(
    profileSettled.value,
    sanitized.handle,
  );

  const warnings: string[] = [];
  let recentPosts: BlueskyPostItem[] = [];
  if (feedSettled.status === 'fulfilled') {
    recentPosts = parseBlueskyAuthorFeedResponse(feedSettled.value, 25);
  } else {
    warnings.push('Recent Bluesky author feed could not be retrieved.');
  }

  return {
    profile,
    recentPosts,
    ...(warnings.length > 0 ? { warnings } : {}),
  };
}

/**
 * Builds the LLM behavioral profiling prompt from Bluesky bio and recent posts.
 */
export function buildBlueskyBehaviorPrompt(result: BlueskyIntelResult): string {
  const { profile, recentPosts } = result;
  const lines: string[] = [
    'Based on this Bluesky activity, build a behavioral profile. What are their core interests, technical skill level, and ideological leanings? Note any potential OPSEC failures (e.g., sharing location or personal details).',
    '',
    `Handle: @${profile.handle}`,
    `Display Name: ${profile.displayName}`,
    `Created At: ${profile.createdAt ?? 'Unknown'}`,
    `Stats: ${profile.followersCount} followers / ${profile.followsCount} following / ${profile.postsCount} posts`,
    `Bio: ${profile.description || 'N/A'}`,
    '',
    `Recent Activity (${Math.min(recentPosts.length, 20)} items):`,
  ];

  if (recentPosts.length === 0) {
    lines.push('- No recent public posts observed');
  } else {
    for (const item of recentPosts.slice(0, 20)) {
      const compact = item.text.replace(/\s+/g, ' ').trim().slice(0, 260);
      lines.push(
        `- [${item.createdAt || 'unknown-time'}] (${item.kind}${item.kind === 'repost' && item.authorHandle ? ` of @${item.authorHandle}` : ''}): ${compact}`,
      );
    }
  }

  lines.push(
    '',
    'Keep the profile concise, structured, and grounded strictly in the observed Bluesky profile and posts.',
  );

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/bluesky-intel`.
 */
export async function runBackendBlueskyIntel(params: {
  handle: string;
  fetchImpl?: typeof fetch;
}): Promise<BlueskyIntelResult> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20_000);

  let res: Response;
  try {
    res = await fetchFn('/api/osint/bluesky-intel', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ handle: params.handle.trim() }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new Error(
      isAbort
        ? 'Bluesky profile request timed out after 20s.'
        : error instanceof Error
          ? `Network error contacting Bluesky intel endpoint: ${error.message}`
          : 'Network error contacting Bluesky intel endpoint.',
    );
  } finally {
    clearTimeout(timer);
  }

  const rawText = await res.text().catch(() => '');
  let json: unknown = null;
  if (rawText) {
    try {
      json = JSON.parse(rawText);
    } catch {
      json = null;
    }
  }

  if (!res.ok) {
    const errMsg =
      json &&
      typeof json === 'object' &&
      typeof (json as { error?: unknown }).error === 'string'
        ? (json as { error: string }).error
        : `Bluesky profile lookup failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  return json as BlueskyIntelResult;
}
