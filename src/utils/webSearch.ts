export interface WebSearchResult {
  title: string;
  url: string;
  snippet: string;
}

export const DUCKDUCKGO_HTML_BASE = 'https://html.duckduckgo.com/html/';
export const WEB_SEARCH_ENDPOINT = '/api/osint/search';
export const MAX_WEB_SEARCH_RESULTS = 10;
export const MAX_WEB_SEARCH_QUERY_LENGTH = 300;
export const WEB_SEARCH_USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';

export class WebSearchError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'WebSearchError';
    this.status = status;
    this.code = code;
  }
}

export function sanitizeWebSearchQuery(
  rawQuery: unknown,
): { valid: true; query: string } | { valid: false; error: string } {
  const query = typeof rawQuery === 'string' ? rawQuery.trim() : '';

  if (!query) {
    return {
      valid: false,
      error: 'Enter a search query.',
    };
  }

  if (query.length > MAX_WEB_SEARCH_QUERY_LENGTH) {
    return {
      valid: false,
      error: `Search query must be ${MAX_WEB_SEARCH_QUERY_LENGTH} characters or fewer.`,
    };
  }

  return { valid: true, query };
}

export function buildDuckDuckGoHtmlUrl(query: string): string {
  return `${DUCKDUCKGO_HTML_BASE}?q=${encodeURIComponent(query.trim())}`;
}

const NAMED_HTML_ENTITIES: Record<string, string> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  ndash: '–',
  mdash: '—',
  hellip: '…',
  lsquo: '‘',
  rsquo: '’',
  ldquo: '“',
  rdquo: '”',
  copy: '©',
  reg: '®',
  middot: '·',
  bull: '•',
};

export function decodeHtmlEntities(input: string): string {
  if (!input) return '';
  return input.replace(
    /&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);/g,
    (fullMatch, entity: string) => {
      if (entity.startsWith('#x') || entity.startsWith('#X')) {
        const codePoint = Number.parseInt(entity.slice(2), 16);
        if (Number.isFinite(codePoint) && codePoint >= 0 && codePoint <= 0x10ffff) {
          try {
            return String.fromCodePoint(codePoint);
          } catch {
            return fullMatch;
          }
        }
        return fullMatch;
      }
      if (entity.startsWith('#')) {
        const codePoint = Number.parseInt(entity.slice(1), 10);
        if (Number.isFinite(codePoint) && codePoint >= 0 && codePoint <= 0x10ffff) {
          try {
            return String.fromCodePoint(codePoint);
          } catch {
            return fullMatch;
          }
        }
        return fullMatch;
      }
      const mapped = NAMED_HTML_ENTITIES[entity.toLowerCase()];
      return mapped !== undefined ? mapped : fullMatch;
    },
  );
}

export function stripHtmlTags(input: string): string {
  if (!input) return '';
  const withoutTags = input.replace(/<[^>]+>/g, ' ');
  return decodeHtmlEntities(withoutTags).replace(/\s+/g, ' ').trim();
}

/**
 * Decodes DuckDuckGo redirect URLs (`/l/?uddg=...` or `//duckduckgo.com/l/?uddg=...`)
 * into the actual target http(s) URL, while rejecting ad/tracking and non-http links.
 */
export function decodeDuckDuckGoRedirectUrl(rawHref: string): string | null {
  const decodedHref = decodeHtmlEntities(rawHref).trim();
  if (!decodedHref) return null;

  // Skip DuckDuckGo ad redirects
  if (/\/y\.js(?:\?|$)/i.test(decodedHref) || /ad_provider=/i.test(decodedHref)) {
    return null;
  }

  let candidateUrl = decodedHref;
  if (candidateUrl.startsWith('//')) {
    candidateUrl = `https:${candidateUrl}`;
  } else if (candidateUrl.startsWith('/')) {
    candidateUrl = `https://duckduckgo.com${candidateUrl}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidateUrl);
  } catch {
    return null;
  }

  const isDdgRedirect =
    (parsed.hostname === 'duckduckgo.com' ||
      parsed.hostname.endsWith('.duckduckgo.com')) &&
    parsed.pathname.startsWith('/l/');

  if (isDdgRedirect) {
    const uddg = parsed.searchParams.get('uddg');
    if (!uddg) return null;

    let targetUrl: URL;
    try {
      targetUrl = new URL(uddg.trim());
    } catch {
      return null;
    }

    if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
      return null;
    }
    return targetUrl.toString();
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return null;
  }

  // Reject internal DuckDuckGo navigation links
  if (
    parsed.hostname === 'duckduckgo.com' ||
    parsed.hostname === 'html.duckduckgo.com' ||
    parsed.hostname === 'lite.duckduckgo.com'
  ) {
    return null;
  }

  return parsed.toString();
}

function extractAttribute(attrs: string, name: string): string | null {
  const pattern = new RegExp(
    `\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>` + '`]+))',
    'i',
  );
  const match = attrs.match(pattern);
  if (!match) return null;
  return match[1] ?? match[2] ?? match[3] ?? null;
}

function isAdPrecedingContext(html: string, anchorIndex: number): boolean {
  const lookbackStart = Math.max(0, anchorIndex - 600);
  const before = html.slice(lookbackStart, anchorIndex);
  const lastResultDivMatch = before.match(
    /<div\b[^>]*class\s*=\s*["'][^"']*\bresult\b[^"']*["'][^>]*>(?![\s\S]*<div\b[^>]*class\s*=\s*["'][^"']*\bresult\b)/i,
  );
  if (!lastResultDivMatch) return false;
  return /\bresult--ad\b/i.test(lastResultDivMatch[0]);
}

/**
 * Extracts up to `limit` organic search results from DuckDuckGo HTML markup
 * using regular expressions.
 */
export function parseDuckDuckGoHtml(
  html: string,
  limit = MAX_WEB_SEARCH_RESULTS,
): WebSearchResult[] {
  if (!html || typeof html !== 'string' || limit <= 0) return [];

  const results: WebSearchResult[] = [];
  const seenUrls = new Set<string>();

  // Locate all result title anchors (`class="...result__a..."`) regardless of attribute order
  const titleAnchorRegex =
    /<a\b([^>]*\bclass\s*=\s*["'][^"']*\bresult__a\b[^"']*["'][^>]*)>([\s\S]*?)<\/a>/gi;

  interface AnchorHit {
    attrs: string;
    innerHtml: string;
    start: number;
    end: number;
  }

  const hits: AnchorHit[] = [];
  let match: RegExpExecArray | null;
  while ((match = titleAnchorRegex.exec(html)) !== null) {
    hits.push({
      attrs: match[1] ?? '',
      innerHtml: match[2] ?? '',
      start: match.index,
      end: titleAnchorRegex.lastIndex,
    });
  }

  const snippetRegex =
    /<(?:a|div|span|p)\b[^>]*\bclass\s*=\s*["'][^"']*\bresult__snippet\b[^"']*["'][^>]*>([\s\S]*?)<\/(?:a|div|span|p)>/i;

  for (let i = 0; i < hits.length && results.length < limit; i++) {
    const hit = hits[i];
    if (isAdPrecedingContext(html, hit.start)) {
      continue;
    }

    const rawHref = extractAttribute(hit.attrs, 'href');
    if (!rawHref) continue;

    const url = decodeDuckDuckGoRedirectUrl(rawHref);
    if (!url) continue;

    const title = stripHtmlTags(hit.innerHtml);
    if (!title) continue;

    if (seenUrls.has(url)) continue;

    const nextStart =
      i + 1 < hits.length ? hits[i + 1].start : Math.min(html.length, hit.end + 3000);
    const segment = html.slice(hit.end, nextStart);
    const snippetMatch = segment.match(snippetRegex);
    const snippet = snippetMatch ? stripHtmlTags(snippetMatch[1] ?? '') : '';

    seenUrls.add(url);
    results.push({ title, url, snippet });
  }

  return results;
}

/**
 * Extracts a clean hostname/domain (without `www.`) from a search result URL
 * for piping into DomainNode.
 */
export function extractDomainFromSearchUrl(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    const hostname = parsed.hostname
      .toLowerCase()
      .replace(/^www\./, '')
      .replace(/\.$/, '');
    return hostname || null;
  } catch {
    return null;
  }
}

export function isDuckDuckGoBlockedHtml(html: string): boolean {
  if (!html) return false;
  return /captcha|anomaly-modal|unfortunately,\s*bots|bots use duckduckgo|challenge-form|verify you are human|cc=botnet/i.test(
    html,
  );
}

export async function runDuckDuckGoSearch(params: {
  query: string;
  timeoutMs?: number;
  limit?: number;
  fetchImpl?: typeof fetch;
}): Promise<WebSearchResult[]> {
  const sanitized = sanitizeWebSearchQuery(params.query);
  if (!sanitized.valid) {
    throw new WebSearchError(sanitized.error, 400, 'INVALID_QUERY');
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const timeoutMs = params.timeoutMs ?? 10_000;
  const limit = params.limit ?? MAX_WEB_SEARCH_RESULTS;
  const targetUrl = buildDuckDuckGoHtmlUrl(sanitized.query);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetchFn(targetUrl, {
      method: 'GET',
      headers: {
        'User-Agent': WEB_SEARCH_USER_AGENT,
        Accept:
          'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
      },
      signal: controller.signal,
    });

    // Check 202/403 before !response.ok because HTTP 202 has response.ok === true
    if (response.status === 202 || response.status === 403) {
      throw new WebSearchError(
        `DuckDuckGo blocked the automated search request (HTTP ${response.status} / anti-bot challenge).`,
        503,
        'SEARCH_BLOCKED',
      );
    }

    if (!response.ok) {
      if (response.status === 429) {
        throw new WebSearchError(
          'DuckDuckGo rate limit reached. Try again shortly.',
          429,
          'UPSTREAM_RATE_LIMITED',
        );
      }
      throw new WebSearchError(
        `DuckDuckGo search returned HTTP ${response.status}.`,
        response.status >= 500 ? 502 : response.status,
        'UPSTREAM_ERROR',
      );
    }

    const html = await response.text();
    if (isDuckDuckGoBlockedHtml(html)) {
      throw new WebSearchError(
        'DuckDuckGo returned a CAPTCHA / anti-bot challenge.',
        503,
        'SEARCH_BLOCKED',
      );
    }

    if (!html.trim()) {
      return [];
    }

    return parseDuckDuckGoHtml(html, limit);
  } catch (error) {
    if (error instanceof WebSearchError) {
      throw error;
    }
    if (error instanceof Error && error.name === 'AbortError') {
      throw new WebSearchError(
        `DuckDuckGo search timed out after ${timeoutMs}ms.`,
        504,
        'UPSTREAM_TIMEOUT',
      );
    }
    throw new WebSearchError(
      error instanceof Error ? error.message : 'DuckDuckGo web search failed.',
      502,
      'UPSTREAM_FETCH_FAILED',
    );
  } finally {
    clearTimeout(timer);
  }
}

export async function runBackendWebSearch(params: {
  query: string;
  fetchImpl?: typeof fetch;
}): Promise<WebSearchResult[]> {
  const sanitized = sanitizeWebSearchQuery(params.query);
  if (!sanitized.valid) {
    throw new Error(sanitized.error);
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const response = await fetchFn(WEB_SEARCH_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ query: sanitized.query }),
  });

  const payload = (await response.json().catch(() => null)) as
    | WebSearchResult[]
    | { error?: string }
    | null;

  if (!response.ok) {
    const message =
      payload && !Array.isArray(payload) && typeof payload.error === 'string'
        ? payload.error
        : `Web search failed (HTTP ${response.status}).`;
    throw new Error(message);
  }

  if (!Array.isArray(payload)) {
    return [];
  }

  return payload.filter(
    (item): item is WebSearchResult =>
      Boolean(item) &&
      typeof item === 'object' &&
      typeof item.title === 'string' &&
      typeof item.url === 'string' &&
      typeof item.snippet === 'string',
  );
}
