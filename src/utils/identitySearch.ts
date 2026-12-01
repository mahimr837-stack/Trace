export type IdentityQueryType = 'username' | 'email';

export interface IdentitySearchResultItem {
  platform: string;
  url: string;
  status: 'found' | 'not_found';
}

export interface IdentityPlatformSpec {
  platform: string;
  buildUrl: (handle: string) => string;
  method?: 'HEAD' | 'GET';
  notFoundMarkers?: readonly string[];
  verifyBody?: (bodyLower: string, handleLower: string) => boolean;
}

export const IDENTITY_PLATFORMS: readonly IdentityPlatformSpec[] = [
  {
    platform: 'GitHub',
    buildUrl: (u) => `https://github.com/${encodeURIComponent(u)}`,
    method: 'HEAD',
  },
  {
    platform: 'Reddit',
    buildUrl: (u) => `https://www.reddit.com/user/${encodeURIComponent(u)}`,
    method: 'GET',
    notFoundMarkers: [
      'sorry, nobody on reddit goes by that name',
      'this account has been suspended',
      'page not found',
    ],
    verifyBody: (bodyLower, handleLower) =>
      bodyLower.includes(`(u/${handleLower}) - reddit`) ||
      bodyLower.includes(`"subreddit":{"display_name":"u_${handleLower}"`),
  },
  {
    platform: 'Twitter/X',
    buildUrl: (u) => `https://x.com/${encodeURIComponent(u)}`,
    method: 'GET',
    notFoundMarkers: [
      "this account doesn't exist",
      'this account doesn’t exist',
      'account suspended',
      'page doesn’t exist',
      "page doesn't exist",
    ],
    verifyBody: (bodyLower, handleLower) =>
      bodyLower.includes(`@${handleLower}`) &&
      !bodyLower.includes('javascript is not available'),
  },
  {
    platform: 'Instagram',
    buildUrl: (u) => `https://www.instagram.com/${encodeURIComponent(u)}/`,
    method: 'GET',
    notFoundMarkers: [
      "sorry, this page isn't available",
      'the link you followed may be broken',
      'page not found',
    ],
    verifyBody: (bodyLower, handleLower) =>
      bodyLower.includes(`(@${handleLower})`) ||
      bodyLower.includes(`"username":"${handleLower}"`),
  },
  {
    platform: 'Steam',
    buildUrl: (u) => `https://steamcommunity.com/id/${encodeURIComponent(u)}`,
    method: 'GET',
    notFoundMarkers: [
      'the specified profile could not be found',
      'steam community :: error',
    ],
  },
  {
    platform: 'Pinterest',
    buildUrl: (u) => `https://www.pinterest.com/${encodeURIComponent(u)}/`,
    method: 'GET',
    notFoundMarkers: [
      'user not found',
      "sorry, we couldn't find that page",
      'page not found',
    ],
  },
  {
    platform: 'Medium',
    buildUrl: (u) => `https://medium.com/@${encodeURIComponent(u)}`,
    method: 'GET',
    notFoundMarkers: [
      'page not found',
      '404',
      'out of nothing, something',
    ],
  },
] as const;

const SAFE_USERNAME_RE = /^[A-Za-z0-9._-]{1,64}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function sanitizeIdentityQuery(
  rawQuery: string,
  type: IdentityQueryType,
): { valid: boolean; normalized: string; derivedHandle: string; error?: string } {
  const trimmed = rawQuery.trim();
  if (!trimmed) {
    return {
      valid: false,
      normalized: '',
      derivedHandle: '',
      error: 'Enter a username or email address to enumerate.',
    };
  }

  if (type === 'email') {
    const emailLower = trimmed.toLowerCase();
    if (!EMAIL_RE.test(emailLower) || emailLower.length > 160) {
      return {
        valid: false,
        normalized: '',
        derivedHandle: '',
        error: 'Enter a valid email address (e.g., target@example.com).',
      };
    }
    const localPart = emailLower
      .split('@')[0]
      .replace(/[^a-z0-9._-]/g, '')
      .slice(0, 64);
    return {
      valid: true,
      normalized: emailLower,
      derivedHandle: SAFE_USERNAME_RE.test(localPart) ? localPart : '',
    };
  }

  const handle = trimmed.replace(/^@+/, '');
  if (!SAFE_USERNAME_RE.test(handle)) {
    return {
      valid: false,
      normalized: '',
      derivedHandle: '',
      error:
        'Invalid username (allowed: letters, digits, ".", "_", "-", max 64 chars).',
    };
  }

  return {
    valid: true,
    normalized: handle,
    derivedHandle: handle,
  };
}

export async function buildGravatarProfileUrl(email: string): Promise<string> {
  const bytes = new TextEncoder().encode(email.trim().toLowerCase());
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  const hash = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `https://gravatar.com/${hash}`;
}

const IDENTITY_REQUEST_HEADERS = {
  'User-Agent':
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
  Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
  'Accept-Language': 'en-US,en;q=0.9',
};

async function checkPlatformSpec(params: {
  spec: IdentityPlatformSpec;
  handle: string;
  timeoutMs: number;
  fetchImpl: typeof fetch;
}): Promise<IdentitySearchResultItem> {
  const { spec, handle, timeoutMs, fetchImpl } = params;
  const url = spec.buildUrl(handle);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const method = spec.method ?? 'GET';
    const res = await fetchImpl(url, {
      method,
      headers: IDENTITY_REQUEST_HEADERS,
      redirect: 'manual',
      signal: controller.signal,
    });

    if (res.status === 200) {
      if (method === 'HEAD') {
        return { platform: spec.platform, url, status: 'found' };
      }

      const bodyLower = (await res.text().catch(() => '')).toLowerCase();
      if (
        spec.notFoundMarkers?.some((marker) => bodyLower.includes(marker))
      ) {
        return { platform: spec.platform, url, status: 'not_found' };
      }
      if (spec.verifyBody && !spec.verifyBody(bodyLower, handle.toLowerCase())) {
        return { platform: spec.platform, url, status: 'not_found' };
      }
      return { platform: spec.platform, url, status: 'found' };
    }

    return { platform: spec.platform, url, status: 'not_found' };
  } catch {
    return { platform: spec.platform, url, status: 'not_found' };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Checks a username or email across curated OSINT platforms in parallel using
 * `Promise.allSettled` and a strict per-request timeout (default 5s).
 */
export async function enumerateIdentity(params: {
  query: string;
  type: IdentityQueryType;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  platforms?: readonly IdentityPlatformSpec[];
}): Promise<IdentitySearchResultItem[]> {
  const {
    query,
    type,
    timeoutMs = 5_000,
    fetchImpl = fetch,
    platforms = IDENTITY_PLATFORMS,
  } = params;

  const sanitized = sanitizeIdentityQuery(query, type);
  if (!sanitized.valid) {
    throw new Error(sanitized.error || 'Invalid identity query.');
  }

  const tasks: Array<Promise<IdentitySearchResultItem>> = [];

  if (type === 'email') {
    const gravatarUrl = await buildGravatarProfileUrl(sanitized.normalized);
    tasks.push(
      checkPlatformSpec({
        spec: {
          platform: 'Gravatar',
          buildUrl: () => gravatarUrl,
          method: 'HEAD',
        },
        handle: sanitized.normalized,
        timeoutMs,
        fetchImpl,
      }),
    );
  }

  if (sanitized.derivedHandle) {
    for (const spec of platforms) {
      tasks.push(
        checkPlatformSpec({
          spec,
          handle: sanitized.derivedHandle,
          timeoutMs,
          fetchImpl,
        }),
      );
    }
  }

  const settled = await Promise.allSettled(tasks);
  return settled
    .filter(
      (
        entry,
      ): entry is PromiseFulfilledResult<IdentitySearchResultItem> =>
        entry.status === 'fulfilled',
    )
    .map((entry) => entry.value);
}

/**
 * Builds the LLM footprint synthesis prompt from discovered platform hits.
 */
export function buildIdentityFootprintPrompt(params: {
  query: string;
  type: IdentityQueryType;
  results: IdentitySearchResultItem[];
}): string {
  const foundHits = params.results.filter((r) => r.status === 'found');
  const lines: string[] = [
    "Based on the platforms where this username/email is registered, what can we infer about the target's persona, interests, profession, or likely geographic region? Note any patterns in the platforms they chose to use.",
    '',
    `Target (${params.type}): ${params.query}`,
    '',
    `Confirmed Registrations (${foundHits.length} of ${params.results.length} checked):`,
  ];

  for (const hit of foundHits) {
    lines.push(`- ${hit.platform}: ${hit.url}`);
  }

  lines.push(
    '',
    'Keep the assessment concise, structured, and strictly grounded in the discovered platform footprint without overstating certainty.',
  );

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/identity-search`.
 */
export async function runBackendIdentitySearch(params: {
  query: string;
  type: IdentityQueryType;
  fetchImpl?: typeof fetch;
}): Promise<IdentitySearchResultItem[]> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 25_000);

  let res: Response;
  try {
    res = await fetchFn('/api/osint/identity-search', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        query: params.query.trim(),
        type: params.type,
      }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    if (isAbort) {
      throw new Error('Identity enumeration timed out after 25s.');
    }
    throw new Error(
      error instanceof Error
        ? `Network error running identity enumeration: ${error.message}`
        : 'Network error running identity enumeration.',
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
      'error' in json &&
      typeof (json as { error?: unknown }).error === 'string'
        ? (json as { error: string }).error
        : `Identity enumeration failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  if (Array.isArray(json)) {
    return json as IdentitySearchResultItem[];
  }
  if (
    json &&
    typeof json === 'object' &&
    Array.isArray((json as { results?: unknown }).results)
  ) {
    return (json as { results: IdentitySearchResultItem[] }).results;
  }
  return [];
}
