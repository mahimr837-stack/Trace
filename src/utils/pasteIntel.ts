export interface PasteSearchHit {
  id: string;
  tags: string[];
  time: string;
  length?: number;
}

export interface PasteEntry {
  id: string;
  time: string;
  tags: string[];
  rawText: string;
  truncated?: boolean;
}

export interface PasteSearchResult {
  query: string;
  totalFound: number;
  pastes: PasteEntry[];
}

export const PSBDMP_API_BASE = 'https://psbdmp.ws/api';
export const PASTE_SEARCH_ENDPOINT = '/api/osint/paste-search';
export const PASTE_USER_AGENT = 'Mozilla/5.0 (compatible; Traceboard-OSINT/1.0)';
export const MAX_TOP_PASTES = 3;
export const MAX_PASTE_RAW_CHARS = 2000;
export const MAX_PASTE_QUERY_LENGTH = 200;

export const PASTE_LEAK_ANALYSIS_PROMPT =
  "Based on these Pastebin dumps, what kind of data has been leaked? Look for indicators of credential stuffing lists (email:password), database dumps (SQL syntax, hashes), or source code. Identify if the target's specific query appears in a dangerous context.";

export class PasteIntelError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'PasteIntelError';
    this.status = status;
    this.code = code;
  }
}

export function sanitizePasteQuery(
  rawQuery: unknown,
): { valid: true; query: string } | { valid: false; error: string } {
  const query = typeof rawQuery === 'string' ? rawQuery.trim() : '';

  if (!query) {
    return {
      valid: false,
      error: 'Enter an email, domain, or IP address to search Pastebin dumps.',
    };
  }

  if (query.length > MAX_PASTE_QUERY_LENGTH) {
    return {
      valid: false,
      error: `Query must be ${MAX_PASTE_QUERY_LENGTH} characters or fewer.`,
    };
  }

  if (/[\r\n\0]/.test(query)) {
    return {
      valid: false,
      error: 'Query cannot contain newline or control characters.',
    };
  }

  return { valid: true, query };
}

export function buildPsbdmpSearchUrl(query: string): string {
  return `${PSBDMP_API_BASE}/search/${encodeURIComponent(query.trim())}`;
}

export function buildPsbdmpGetUrl(id: string): string {
  return `${PSBDMP_API_BASE}/get/${encodeURIComponent(id.trim())}`;
}

export function buildPastebinViewUrl(id: string): string {
  return `https://pastebin.com/${encodeURIComponent(id.trim())}`;
}

export function normalizePasteTags(rawTags: unknown): string[] {
  let parts: string[] = [];
  if (Array.isArray(rawTags)) {
    parts = rawTags.filter((t): t is string => typeof t === 'string');
  } else if (typeof rawTags === 'string') {
    parts = rawTags.split(/[,\s]+/);
  }

  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of parts) {
    const cleaned = raw.trim();
    if (!cleaned) continue;
    const key = cleaned.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(cleaned);
    if (out.length >= 10) break;
  }
  return out;
}

/**
 * Parses the JSON response from `https://psbdmp.ws/api/search/{query}` into a
 * normalized `{ totalFound, hits }` structure, supporting both direct arrays
 * and `{ count, data }` envelopes.
 */
export function parsePsbdmpSearchResponse(json: unknown): {
  totalFound: number;
  hits: PasteSearchHit[];
} {
  let rawItems: unknown[] = [];
  let reportedCount: number | null = null;

  if (Array.isArray(json)) {
    rawItems = json;
  } else if (json && typeof json === 'object') {
    const obj = json as Record<string, unknown>;
    if (Array.isArray(obj.data)) {
      rawItems = obj.data;
    } else if (Array.isArray(obj.pastes)) {
      rawItems = obj.pastes;
    }
    if (typeof obj.count === 'number' && Number.isFinite(obj.count) && obj.count >= 0) {
      reportedCount = Math.floor(obj.count);
    }
  }

  const hits: PasteSearchHit[] = [];
  const seenIds = new Set<string>();

  for (const item of rawItems) {
    if (!item || typeof item !== 'object') continue;
    const row = item as Record<string, unknown>;
    const id = typeof row.id === 'string' ? row.id.trim() : '';
    if (!id || seenIds.has(id)) continue;
    seenIds.add(id);

    const time =
      typeof row.time === 'string' && row.time.trim()
        ? row.time.trim()
        : 'Unknown';
    const tags = normalizePasteTags(row.tags);
    const length =
      typeof row.length === 'number' && Number.isFinite(row.length)
        ? row.length
        : undefined;

    hits.push({
      id,
      tags,
      time,
      ...(length !== undefined ? { length } : {}),
    });
  }

  const totalFound =
    reportedCount !== null && reportedCount >= hits.length
      ? reportedCount
      : hits.length;

  return { totalFound, hits };
}

/**
 * Extracts and truncates raw paste content to `maxChars` (default 2000).
 */
export function extractPasteRawText(
  payload: unknown,
  maxChars = MAX_PASTE_RAW_CHARS,
): { rawText: string; truncated: boolean } {
  let text = '';

  if (typeof payload === 'string') {
    text = payload;
  } else if (payload && typeof payload === 'object') {
    const obj = payload as Record<string, unknown>;
    if (typeof obj.content === 'string') {
      text = obj.content;
    } else if (typeof obj.data === 'string') {
      text = obj.data;
    } else if (typeof obj.text === 'string') {
      text = obj.text;
    } else if (typeof obj.raw === 'string') {
      text = obj.raw;
    }
  }

  if (text.length > maxChars) {
    return {
      rawText: text.slice(0, maxChars),
      truncated: true,
    };
  }

  return {
    rawText: text,
    truncated: false,
  };
}

async function fetchSinglePasteRawText(params: {
  id: string;
  maxChars: number;
  timeoutMs: number;
  fetchFn: typeof fetch;
}): Promise<{ rawText: string; truncated: boolean }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), params.timeoutMs);

  try {
    const response = await params.fetchFn(buildPsbdmpGetUrl(params.id), {
      method: 'GET',
      headers: {
        'User-Agent': PASTE_USER_AGENT,
        Accept: 'application/json, text/plain;q=0.9, */*;q=0.8',
      },
      signal: controller.signal,
    });

    if (!response.ok) {
      return { rawText: '', truncated: false };
    }

    const bodyText = await response.text();
    if (!bodyText.trim()) {
      return { rawText: '', truncated: false };
    }

    // psbdmp /api/get/{id} may return either a JSON envelope or raw text
    const trimmed = bodyText.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('"')) {
      try {
        const parsedJson = JSON.parse(bodyText) as unknown;
        return extractPasteRawText(parsedJson, params.maxChars);
      } catch {
        // Fall through to raw plain text
      }
    }

    return extractPasteRawText(bodyText, params.maxChars);
  } catch {
    return { rawText: '', truncated: false };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Searches `psbdmp.ws` for matching Pastebin dumps and retrieves the raw text
 * for the top 3 matches in parallel (truncated to 2000 chars each).
 */
export async function runPsbdmpPasteSearch(params: {
  query: string;
  topLimit?: number;
  maxChars?: number;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<PasteSearchResult> {
  const sanitized = sanitizePasteQuery(params.query);
  if (!sanitized.valid) {
    throw new PasteIntelError(sanitized.error, 400, 'INVALID_QUERY');
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const topLimit = params.topLimit ?? MAX_TOP_PASTES;
  const maxChars = params.maxChars ?? MAX_PASTE_RAW_CHARS;
  const timeoutMs = params.timeoutMs ?? 10_000;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let searchJson: unknown;
  try {
    const response = await fetchFn(buildPsbdmpSearchUrl(sanitized.query), {
      method: 'GET',
      headers: {
        'User-Agent': PASTE_USER_AGENT,
        Accept: 'application/json',
      },
      signal: controller.signal,
    });

    if (response.status === 404) {
      return {
        query: sanitized.query,
        totalFound: 0,
        pastes: [],
      };
    }

    if (response.status === 429) {
      throw new PasteIntelError(
        'Pastebin archive (psbdmp.ws) rate limit reached. Try again shortly.',
        429,
        'UPSTREAM_RATE_LIMITED',
      );
    }

    if (!response.ok) {
      throw new PasteIntelError(
        `Pastebin archive (psbdmp.ws) returned HTTP ${response.status}.`,
        response.status >= 500 ? 502 : response.status,
        'UPSTREAM_ERROR',
      );
    }

    const bodyText = await response.text();
    if (!bodyText.trim()) {
      return {
        query: sanitized.query,
        totalFound: 0,
        pastes: [],
      };
    }

    try {
      searchJson = JSON.parse(bodyText) as unknown;
    } catch {
      return {
        query: sanitized.query,
        totalFound: 0,
        pastes: [],
      };
    }
  } catch (error) {
    if (error instanceof PasteIntelError) {
      throw error;
    }
    if (error instanceof Error && error.name === 'AbortError') {
      throw new PasteIntelError(
        `Pastebin search timed out after ${timeoutMs}ms.`,
        504,
        'UPSTREAM_TIMEOUT',
      );
    }
    const errObj = error as {
      code?: unknown;
      message?: unknown;
      cause?: { code?: unknown; message?: unknown };
    } | null;
    const rawCode = String(errObj?.cause?.code ?? errObj?.code ?? '');
    const rawMsg = `${String(errObj?.message ?? '')} ${String(errObj?.cause?.message ?? '')}`;
    const isUpstreamDead =
      /^(ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ERR_NAME_NOT_RESOLVED)$/.test(rawCode) ||
      /ENOTFOUND|getaddrinfo|fetch failed/i.test(rawMsg);
    if (isUpstreamDead) {
      throw new PasteIntelError(
        'Pastebin archive upstream (psbdmp.ws) is unreachable or offline (DNS ENOTFOUND). Configure IntelX or use an alternate paste source.',
        502,
        'UPSTREAM_DEAD',
      );
    }
    throw new PasteIntelError(
      error instanceof Error ? error.message : 'Pastebin archive search failed.',
      502,
      'UPSTREAM_FETCH_FAILED',
    );
  } finally {
    clearTimeout(timer);
  }

  const { totalFound, hits } = parsePsbdmpSearchResponse(searchJson);
  if (hits.length === 0) {
    return {
      query: sanitized.query,
      totalFound: 0,
      pastes: [],
    };
  }

  const topHits = hits.slice(0, topLimit);
  const pastes = await Promise.all(
    topHits.map(async (hit): Promise<PasteEntry> => {
      const { rawText, truncated } = await fetchSinglePasteRawText({
        id: hit.id,
        maxChars,
        timeoutMs: Math.min(timeoutMs, 8_000),
        fetchFn,
      });

      return {
        id: hit.id,
        time: hit.time,
        tags: hit.tags,
        rawText,
        ...(truncated ? { truncated: true } : {}),
      };
    }),
  );

  return {
    query: sanitized.query,
    totalFound,
    pastes,
  };
}

/**
 * Builds the LLM leak synthesis prompt from extracted Pastebin snippets.
 */
export function buildPasteLeakPrompt(result: PasteSearchResult): string {
  const lines = [
    PASTE_LEAK_ANALYSIS_PROMPT,
    '',
    'Pastebin Archive Search Summary:',
    `- Target Query: ${result.query}`,
    `- Total Pastes Found: ${result.totalFound}`,
    `- Retrieved Top Pastes: ${result.pastes.length}`,
  ];

  for (const [idx, paste] of result.pastes.entries()) {
    lines.push(
      '',
      `--- Paste #${idx + 1} (ID: ${paste.id} | Time: ${paste.time} | Tags: ${paste.tags.length > 0 ? paste.tags.join(', ') : 'none'}) ---`,
      paste.rawText.trim() || '[No raw text retrieved]',
    );
  }

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/paste-search`.
 */
export async function runBackendPasteSearch(params: {
  query: string;
  fetchImpl?: typeof fetch;
}): Promise<PasteSearchResult> {
  const sanitized = sanitizePasteQuery(params.query);
  if (!sanitized.valid) {
    throw new Error(sanitized.error);
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const response = await fetchFn(PASTE_SEARCH_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ query: sanitized.query }),
  });

  const payload = (await response.json().catch(() => null)) as
    | PasteSearchResult
    | { error?: string }
    | null;

  if (!response.ok) {
    const message =
      payload && 'error' in payload && typeof payload.error === 'string'
        ? payload.error
        : `Pastebin search failed (HTTP ${response.status}).`;
    throw new Error(message);
  }

  if (
    !payload ||
    typeof payload !== 'object' ||
    typeof (payload as PasteSearchResult).totalFound !== 'number' ||
    !Array.isArray((payload as PasteSearchResult).pastes)
  ) {
    throw new Error('Server returned an invalid paste search response.');
  }

  return {
    query:
      typeof (payload as PasteSearchResult).query === 'string'
        ? (payload as PasteSearchResult).query
        : sanitized.query,
    totalFound: (payload as PasteSearchResult).totalFound,
    pastes: (payload as PasteSearchResult).pastes,
  };
}
