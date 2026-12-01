export const REDDIT_BASE_URL = 'https://www.reddit.com';
export const REDDIT_USER_AGENT = 'Traceboard-OSINT/1.0';

export interface RedditProfileStats {
  username: string;
  createdUtc: number | null;
  createdIso: string | null;
  accountAge: string;
  linkKarma: number;
  commentKarma: number;
  totalKarma: number;
  hasVerifiedEmail: boolean | null;
  isMod: boolean;
  isGold: boolean;
  profileUrl: string;
}

export interface SubredditActivityCount {
  subreddit: string;
  count: number;
  posts: number;
  comments: number;
}

export interface RedditActivityItem {
  kind: 'post' | 'comment';
  id: string;
  subreddit: string;
  createdUtc: number;
  createdIso: string;
  snippet: string;
  score: number;
  permalink: string;
}

export interface RedditIntelResult {
  profile: RedditProfileStats;
  topSubreddits: SubredditActivityCount[];
  recentActivity: RedditActivityItem[];
  activitySummary: {
    postsAnalyzed: number;
    commentsAnalyzed: number;
  };
  warnings?: string[];
}

export class RedditIntelError extends Error {
  status: number;
  code: string;
  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'RedditIntelError';
    this.status = status;
    this.code = code;
  }
}

const REDDIT_USERNAME_PATTERN = /^[A-Za-z0-9_-]{3,20}$/;

export function sanitizeRedditUsername(
  rawUsername: unknown,
): { valid: true; username: string } | { valid: false; error: string } {
  if (typeof rawUsername !== 'string') {
    return { valid: false, error: 'Enter a Reddit username to analyze.' };
  }

  const stripped = rawUsername
    .trim()
    .replace(/^https?:\/\/(?:www\.|old\.)?reddit\.com\/u(?:ser)?\//i, '')
    .replace(/^\/?u\//i, '')
    .replace(/^@/, '')
    .replace(/\/.*$/, '')
    .trim();

  if (!stripped) {
    return { valid: false, error: 'Enter a Reddit username to analyze.' };
  }

  if (!REDDIT_USERNAME_PATTERN.test(stripped)) {
    return {
      valid: false,
      error:
        'Reddit usernames must be 3–20 characters containing only letters, numbers, underscores, or hyphens.',
    };
  }

  return { valid: true, username: stripped };
}

export function formatAccountAge(
  createdUtc: number | null,
  nowMs = Date.now(),
): string {
  if (createdUtc === null || !Number.isFinite(createdUtc) || createdUtc <= 0) {
    return 'Unknown';
  }
  const diffSec = Math.max(0, Math.floor(nowMs / 1000 - createdUtc));
  const totalDays = Math.floor(diffSec / 86_400);
  if (totalDays < 1) return '<1d';
  const years = Math.floor(totalDays / 365);
  const remAfterYears = totalDays % 365;
  const months = Math.floor(remAfterYears / 30);
  const days = remAfterYears % 30;

  if (years > 0) {
    return months > 0 ? `${years}y ${months}m` : `${years}y`;
  }
  if (months > 0) {
    return days > 0 ? `${months}m ${days}d` : `${months}m`;
  }
  return `${totalDays}d`;
}

function cleanSnippet(raw: unknown, maxLen = 240): string {
  if (typeof raw !== 'string') return '';
  const collapsed = raw.replace(/\s+/g, ' ').trim();
  if (!collapsed) return '';
  return collapsed.length > maxLen
    ? `${collapsed.slice(0, maxLen - 1).trimEnd()}…`
    : collapsed;
}

export function parseRedditAboutResponse(
  json: unknown,
  fallbackUsername: string,
  nowMs = Date.now(),
): RedditProfileStats {
  if (!json || typeof json !== 'object') {
    throw new RedditIntelError(
      'Invalid profile JSON received from Reddit.',
      502,
      'UPSTREAM_INVALID_JSON',
    );
  }

  const root = json as { error?: unknown; message?: unknown; data?: unknown };
  if (root.error === 404) {
    throw new RedditIntelError(
      `Reddit user u/${fallbackUsername} was not found.`,
      404,
      'USER_NOT_FOUND',
    );
  }

  const data =
    root.data && typeof root.data === 'object'
      ? (root.data as Record<string, unknown>)
      : null;

  if (!data) {
    throw new RedditIntelError(
      `Unable to read profile data for u/${fallbackUsername}.`,
      502,
      'UPSTREAM_INVALID_JSON',
    );
  }

  if (data.is_suspended === true) {
    throw new RedditIntelError(
      `Reddit account u/${fallbackUsername} is suspended.`,
      404,
      'USER_SUSPENDED',
    );
  }

  const username =
    typeof data.name === 'string' && data.name.trim()
      ? data.name.trim()
      : fallbackUsername;
  const createdUtc =
    typeof data.created_utc === 'number' && Number.isFinite(data.created_utc)
      ? data.created_utc
      : null;
  const linkKarma =
    typeof data.link_karma === 'number' && Number.isFinite(data.link_karma)
      ? data.link_karma
      : 0;
  const commentKarma =
    typeof data.comment_karma === 'number' &&
    Number.isFinite(data.comment_karma)
      ? data.comment_karma
      : 0;
  const totalKarma =
    typeof data.total_karma === 'number' && Number.isFinite(data.total_karma)
      ? data.total_karma
      : linkKarma + commentKarma;

  return {
    username,
    createdUtc,
    createdIso: createdUtc ? new Date(createdUtc * 1000).toISOString() : null,
    accountAge: formatAccountAge(createdUtc, nowMs),
    linkKarma,
    commentKarma,
    totalKarma,
    hasVerifiedEmail:
      typeof data.has_verified_email === 'boolean'
        ? data.has_verified_email
        : null,
    isMod: data.is_mod === true,
    isGold: data.is_gold === true,
    profileUrl: `${REDDIT_BASE_URL}/user/${encodeURIComponent(username)}`,
  };
}

export function parseRedditListingChildren(
  json: unknown,
  expectedKind: 'post' | 'comment',
): RedditActivityItem[] {
  if (!json || typeof json !== 'object') return [];
  const data = (json as { data?: { children?: unknown } }).data;
  if (!data || !Array.isArray(data.children)) return [];

  const items: RedditActivityItem[] = [];
  for (const child of data.children) {
    if (!child || typeof child !== 'object') continue;
    const rawData = (child as { data?: unknown }).data;
    if (!rawData || typeof rawData !== 'object') continue;
    const d = rawData as Record<string, unknown>;

    const subreddit =
      typeof d.subreddit === 'string' && d.subreddit.trim()
        ? d.subreddit.trim()
        : '';
    if (!subreddit) continue;

    const createdUtc =
      typeof d.created_utc === 'number' && Number.isFinite(d.created_utc)
        ? d.created_utc
        : 0;
    const id =
      typeof d.id === 'string' && d.id.trim()
        ? d.id.trim()
        : `${expectedKind}-${items.length}`;
    const score =
      typeof d.score === 'number' && Number.isFinite(d.score) ? d.score : 0;
    const rawPermalink =
      typeof d.permalink === 'string' && d.permalink.trim()
        ? d.permalink.trim()
        : '';
    const permalink = rawPermalink.startsWith('http')
      ? rawPermalink
      : rawPermalink
        ? `${REDDIT_BASE_URL}${rawPermalink.startsWith('/') ? '' : '/'}${rawPermalink}`
        : `${REDDIT_BASE_URL}/r/${encodeURIComponent(subreddit)}`;

    let snippet = '';
    if (expectedKind === 'post') {
      const title = cleanSnippet(d.title, 180);
      const selftext = cleanSnippet(d.selftext, 100);
      snippet =
        title && selftext
          ? cleanSnippet(`${title} — ${selftext}`, 240)
          : title || selftext || '(Untitled post)';
    } else {
      snippet = cleanSnippet(d.body, 240) || '(Empty comment)';
    }

    items.push({
      kind: expectedKind,
      id,
      subreddit,
      createdUtc,
      createdIso: createdUtc ? new Date(createdUtc * 1000).toISOString() : '',
      snippet,
      score,
      permalink,
    });
  }

  return items;
}

export function aggregateSubreddits(
  items: RedditActivityItem[],
  limit = 10,
): SubredditActivityCount[] {
  const byKey = new Map<string, SubredditActivityCount>();

  for (const item of items) {
    const key = item.subreddit.toLowerCase();
    const existing = byKey.get(key);
    if (existing) {
      existing.count += 1;
      if (item.kind === 'post') existing.posts += 1;
      else existing.comments += 1;
    } else {
      byKey.set(key, {
        subreddit: item.subreddit,
        count: 1,
        posts: item.kind === 'post' ? 1 : 0,
        comments: item.kind === 'comment' ? 1 : 0,
      });
    }
  }

  return Array.from(byKey.values())
    .sort((a, b) => {
      if (b.count !== a.count) return b.count - a.count;
      return a.subreddit.localeCompare(b.subreddit);
    })
    .slice(0, limit);
}

async function fetchRedditJson(params: {
  url: string;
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
        'User-Agent': REDDIT_USER_AGENT,
        Accept: 'application/json',
      },
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new RedditIntelError(
      isAbort
        ? `Reddit API request timed out after ${Math.round(params.timeoutMs / 1000)}s.`
        : 'Network error contacting Reddit API.',
      504,
      isAbort ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_NETWORK_ERROR',
    );
  } finally {
    clearTimeout(timer);
  }

  if (res.status === 404) {
    throw new RedditIntelError('Reddit user not found.', 404, 'USER_NOT_FOUND');
  }

  if (res.status === 429) {
    throw new RedditIntelError(
      'Reddit rate limit reached (HTTP 429). Wait briefly and retry.',
      429,
      'REDDIT_RATE_LIMITED',
    );
  }

  const rawText = await res.text().catch(() => '');
  const contentType = (res.headers.get('content-type') || '').toLowerCase();

  if (res.status === 403 || contentType.includes('text/html')) {
    throw new RedditIntelError(
      'Reddit blocked unauthenticated JSON requests from this network (HTTP 403). Try from an unblocked residential IP.',
      403,
      'REDDIT_WAF_BLOCKED',
    );
  }

  if (!res.ok) {
    throw new RedditIntelError(
      `Reddit API returned HTTP ${res.status}.`,
      502,
      'UPSTREAM_ERROR',
    );
  }

  try {
    return JSON.parse(rawText);
  } catch {
    throw new RedditIntelError(
      'Reddit returned a non-JSON response.',
      502,
      'UPSTREAM_INVALID_JSON',
    );
  }
}

export async function runRedditIntel(params: {
  username: unknown;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  nowMs?: number;
}): Promise<RedditIntelResult> {
  const {
    username,
    timeoutMs = 10_000,
    fetchImpl = fetch,
    nowMs = Date.now(),
  } = params;

  const sanitized = sanitizeRedditUsername(username);
  if (!sanitized.valid) {
    throw new RedditIntelError(sanitized.error, 400, 'INVALID_USERNAME');
  }

  const encoded = encodeURIComponent(sanitized.username);
  const aboutUrl = `${REDDIT_BASE_URL}/user/${encoded}/about.json`;
  const commentsUrl = `${REDDIT_BASE_URL}/user/${encoded}/comments.json?limit=50`;
  const submittedUrl = `${REDDIT_BASE_URL}/user/${encoded}/submitted.json?limit=50`;

  const [aboutSettled, commentsSettled, submittedSettled] =
    await Promise.allSettled([
      fetchRedditJson({ url: aboutUrl, timeoutMs, fetchImpl }),
      fetchRedditJson({ url: commentsUrl, timeoutMs, fetchImpl }),
      fetchRedditJson({ url: submittedUrl, timeoutMs, fetchImpl }),
    ]);

  if (aboutSettled.status === 'rejected') {
    throw aboutSettled.reason;
  }

  const profile = parseRedditAboutResponse(
    aboutSettled.value,
    sanitized.username,
    nowMs,
  );

  const warnings: string[] = [];
  let comments: RedditActivityItem[] = [];
  let posts: RedditActivityItem[] = [];

  if (commentsSettled.status === 'fulfilled') {
    comments = parseRedditListingChildren(commentsSettled.value, 'comment');
  } else {
    warnings.push('Recent comments could not be retrieved.');
  }

  if (submittedSettled.status === 'fulfilled') {
    posts = parseRedditListingChildren(submittedSettled.value, 'post');
  } else {
    warnings.push('Recent submissions could not be retrieved.');
  }

  const allActivity = [...posts, ...comments].sort(
    (a, b) => b.createdUtc - a.createdUtc,
  );
  const topSubreddits = aggregateSubreddits(allActivity, 10);
  const recentActivity = allActivity.slice(0, 15);

  return {
    profile,
    topSubreddits,
    recentActivity,
    activitySummary: {
      postsAnalyzed: posts.length,
      commentsAnalyzed: comments.length,
    },
    ...(warnings.length > 0 ? { warnings } : {}),
  };
}

/**
 * Builds the LLM behavioral profiling prompt from Reddit subreddit distribution and recent snippets.
 */
export function buildRedditBehaviorPrompt(result: RedditIntelResult): string {
  const { profile, topSubreddits, recentActivity } = result;
  const lines: string[] = [
    'Based on this Reddit activity, build a behavioral profile. What are their interests, technical skill level, ideological leanings, and active times? Note any potential OPSEC failures (e.g., sharing location, personal details, or timezone leaks).',
    '',
    `Account: u/${profile.username}`,
    `Created: ${profile.createdIso ?? 'Unknown'} (Age: ${profile.accountAge})`,
    `Karma: ${profile.linkKarma} link / ${profile.commentKarma} comment (Verified Email: ${profile.hasVerifiedEmail === null ? 'Unknown' : profile.hasVerifiedEmail ? 'Yes' : 'No'})`,
    '',
    `Top Subreddits (${topSubreddits.length}):`,
  ];

  if (topSubreddits.length === 0) {
    lines.push('- None observed');
  } else {
    for (const sub of topSubreddits) {
      lines.push(
        `- r/${sub.subreddit}: ${sub.count} (${sub.posts} posts, ${sub.comments} comments)`,
      );
    }
  }

  lines.push('', `Recent Activity Snippets (${Math.min(recentActivity.length, 15)}):`);
  if (recentActivity.length === 0) {
    lines.push('- No recent public activity observed');
  } else {
    for (const item of recentActivity.slice(0, 15)) {
      lines.push(
        `- [${item.createdIso || 'unknown-time'}] (${item.kind} in r/${item.subreddit}, score ${item.score}): ${item.snippet}`,
      );
    }
  }

  lines.push(
    '',
    'Keep the behavioral profile objective, structured, and grounded strictly in the observed Reddit data.',
  );

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/reddit-intel`.
 */
export async function runBackendRedditIntel(params: {
  username: string;
  fetchImpl?: typeof fetch;
}): Promise<RedditIntelResult> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20_000);

  let res: Response;
  try {
    res = await fetchFn('/api/osint/reddit-intel', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: params.username.trim() }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new Error(
      isAbort
        ? 'Reddit profile request timed out after 20s.'
        : error instanceof Error
          ? `Network error contacting Reddit intel endpoint: ${error.message}`
          : 'Network error contacting Reddit intel endpoint.',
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
        : `Reddit profile lookup failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  return json as RedditIntelResult;
}
