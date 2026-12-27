export const WAYBACK_CDX_BASE = 'https://web.archive.org/cdx/search/cdx';
export const SERVER_ARCHIVE_ENDPOINT = '/api/osint/archive';
export const ARCHIVE_RECON_ENDPOINT = '/api/osint/archive-recon';
export const ARCHIVE_USER_AGENT = 'Traceboard-OSINT/1.0';

export interface ArchiveSnapshot {
  timestamp: string;
  formattedDate: string;
  originalUrl: string;
  snapshotUrl: string;
  statusCode: string;
  mimeType: string;
}

export interface ArchiveCheckResponse {
  url: string;
  snapshots: ArchiveSnapshot[];
}

export interface ArchiveHistoricalUrl {
  timestamp: string;
  formattedDate: string;
  originalUrl: string;
  archiveUrl: string;
  statusCode: string;
  mimeType: string;
}

export interface ArchiveReconResult {
  target: string;
  totalUniqueUrls: number;
  firstCaptureDate: string | null;
  latestCaptureDate: string | null;
  firstTimestamp: string | null;
  latestTimestamp: string | null;
  urls: ArchiveHistoricalUrl[];
}

export class ArchiveReconError extends Error {
  status: number;
  code: string;
  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'ArchiveReconError';
    this.status = status;
    this.code = code;
  }
}

/**
 * Formats a 14-digit Wayback Machine timestamp (`YYYYMMDDHHmmss`) into a readable UTC string.
 */
export function formatWaybackTimestamp(timestamp: string): string {
  const clean = timestamp.trim();
  if (!/^\d{8,14}$/.test(clean)) return clean;
  const year = clean.slice(0, 4);
  const month = clean.slice(4, 6);
  const day = clean.slice(6, 8);
  if (clean.length < 12) {
    return `${year}-${month}-${day}`;
  }
  const hour = clean.slice(8, 10);
  const minute = clean.slice(10, 12);
  return `${year}-${month}-${day} ${hour}:${minute} UTC`;
}

/**
 * Builds the legacy Wayback Machine CDX API query URL for `/api/osint/archive`.
 */
export function buildWaybackCdxUrl(targetUrl: string, limit = 20): string {
  const encoded = encodeURIComponent(targetUrl.trim());
  return `${WAYBACK_CDX_BASE}?url=${encoded}&output=json&limit=${limit}`;
}

const DOMAIN_HOST_PATTERN =
  /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$/;

/**
 * Normalizes and validates a domain or URL target for Wayback CDX recon.
 */
export function sanitizeArchiveTarget(
  rawUrl?: unknown,
  rawDomain?: unknown,
): { valid: true; target: string } | { valid: false; error: string } {
  const candidate =
    typeof rawDomain === 'string' && rawDomain.trim()
      ? rawDomain.trim()
      : typeof rawUrl === 'string' && rawUrl.trim()
        ? rawUrl.trim()
        : '';

  if (!candidate) {
    return {
      valid: false,
      error: 'Enter a domain or URL to query the Wayback Machine (e.g., example.com).',
    };
  }

  if (/\s/.test(candidate)) {
    return {
      valid: false,
      error: 'Target domain or URL cannot contain whitespace.',
    };
  }

  const withScheme = /^https?:\/\//i.test(candidate)
    ? candidate
    : `https://${candidate}`;

  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    return {
      valid: false,
      error: 'Invalid domain or URL format for Wayback Machine lookup.',
    };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!DOMAIN_HOST_PATTERN.test(hostname)) {
    return {
      valid: false,
      error: 'Enter a valid public domain name (e.g., example.com).',
    };
  }

  const cleanPath = parsed.pathname
    .replace(/\/\*+$/, '')
    .replace(/\/+$/, '');
  const target = cleanPath ? `${hostname}${cleanPath}` : hostname;

  return { valid: true, target };
}

/**
 * Builds the Wayback CDX wildcard recon URL (`url={target}/*&output=json&limit=100&collapse=urlkey`).
 */
export function buildArchiveReconCdxUrl(target: string, limit = 100): string {
  const cleanTarget = target.trim().replace(/\/\*+$/, '').replace(/\/+$/, '');
  return `${WAYBACK_CDX_BASE}?url=${encodeURIComponent(`${cleanTarget}/*`)}&output=json&limit=${limit}&collapse=urlkey&fl=timestamp,original,statuscode,mimetype`;
}

/**
 * Extracts a candidate URL or domain from freeform text (such as OCR or Chat output).
 */
export function extractCandidateArchiveUrl(rawText: string): string {
  const trimmed = rawText.trim();
  if (!trimmed) return '';

  const httpMatch = trimmed.match(/https?:\/\/[^\s"'<>()]+/i);
  if (httpMatch) {
    return httpMatch[0].replace(/[.,;:!?)\]]+$/, '');
  }

  const domainMatch = trimmed.match(
    /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?:\/[^\s"'<>()]*)?/i,
  );
  if (domainMatch) {
    return domainMatch[0].replace(/[.,;:!?)\]]+$/, '');
  }

  return '';
}

/**
 * Parses the Wayback CDX JSON matrix (`[headerRow, ...dataRows]`) into clickable snapshot links.
 */
export function parseWaybackCdxResponse(payload: unknown): ArchiveSnapshot[] {
  if (!Array.isArray(payload) || payload.length < 2) return [];
  const headerRow = payload[0];
  if (!Array.isArray(headerRow)) return [];

  const colIndex = new Map<string, number>();
  headerRow.forEach((col, idx) => {
    if (typeof col === 'string') {
      colIndex.set(col.toLowerCase(), idx);
    }
  });

  const tsIdx = colIndex.get('timestamp') ?? 1;
  const origIdx = colIndex.get('original') ?? 2;
  const mimeIdx = colIndex.get('mimetype') ?? 3;
  const statusIdx = colIndex.get('statuscode') ?? 4;

  const snapshots: ArchiveSnapshot[] = [];
  const seen = new Set<string>();

  for (let i = 1; i < payload.length; i++) {
    const row = payload[i];
    if (!Array.isArray(row)) continue;

    const timestamp = typeof row[tsIdx] === 'string' ? row[tsIdx].trim() : '';
    const originalUrl =
      typeof row[origIdx] === 'string' ? row[origIdx].trim() : '';
    if (!timestamp || !originalUrl) continue;

    const snapshotUrl = `https://web.archive.org/web/${timestamp}/${originalUrl}`;
    if (seen.has(snapshotUrl)) continue;
    seen.add(snapshotUrl);

    snapshots.push({
      timestamp,
      formattedDate: formatWaybackTimestamp(timestamp),
      originalUrl,
      snapshotUrl,
      statusCode: typeof row[statusIdx] === 'string' ? row[statusIdx] : '-',
      mimeType: typeof row[mimeIdx] === 'string' ? row[mimeIdx] : 'unknown',
    });
  }

  return snapshots;
}

/**
 * Parses a Wayback Machine CDX JSON response into an ArchiveReconResult with
 * total unique archived URLs, first/latest capture dates, and direct Wayback links.
 */
export function parseArchiveReconCdxResponse(
  payload: unknown,
  target: string,
): ArchiveReconResult {
  if (!Array.isArray(payload) || payload.length < 2) {
    return {
      target,
      totalUniqueUrls: 0,
      firstCaptureDate: null,
      latestCaptureDate: null,
      firstTimestamp: null,
      latestTimestamp: null,
      urls: [],
    };
  }

  const headerRow = payload[0];
  if (!Array.isArray(headerRow)) {
    return {
      target,
      totalUniqueUrls: 0,
      firstCaptureDate: null,
      latestCaptureDate: null,
      firstTimestamp: null,
      latestTimestamp: null,
      urls: [],
    };
  }

  const colIndex = new Map<string, number>();
  headerRow.forEach((col, idx) => {
    if (typeof col === 'string') {
      colIndex.set(col.toLowerCase(), idx);
    }
  });

  const tsIdx = colIndex.get('timestamp') ?? 0;
  const origIdx = colIndex.get('original') ?? 1;
  const statusIdx = colIndex.get('statuscode') ?? 2;
  const mimeIdx = colIndex.get('mimetype') ?? 3;

  let firstTimestamp: string | null = null;
  let latestTimestamp: string | null = null;
  const seenUrls = new Set<string>();
  const urls: ArchiveHistoricalUrl[] = [];

  for (let i = 1; i < payload.length; i++) {
    const row = payload[i];
    if (!Array.isArray(row)) continue;

    const timestamp = typeof row[tsIdx] === 'string' ? row[tsIdx].trim() : '';
    const originalUrl =
      typeof row[origIdx] === 'string' ? row[origIdx].trim() : '';
    if (!timestamp || !originalUrl) continue;

    if (!firstTimestamp || timestamp < firstTimestamp) {
      firstTimestamp = timestamp;
    }
    if (!latestTimestamp || timestamp > latestTimestamp) {
      latestTimestamp = timestamp;
    }

    const dedupeKey = originalUrl.toLowerCase();
    if (seenUrls.has(dedupeKey)) continue;
    seenUrls.add(dedupeKey);

    urls.push({
      timestamp,
      formattedDate: formatWaybackTimestamp(timestamp),
      originalUrl,
      archiveUrl: `https://web.archive.org/web/${timestamp}/${originalUrl}`,
      statusCode: typeof row[statusIdx] === 'string' ? row[statusIdx].trim() : '-',
      mimeType: typeof row[mimeIdx] === 'string' ? row[mimeIdx].trim() : 'unknown',
    });
  }

  return {
    target,
    totalUniqueUrls: urls.length,
    firstCaptureDate: firstTimestamp
      ? formatWaybackTimestamp(firstTimestamp)
      : null,
    latestCaptureDate: latestTimestamp
      ? formatWaybackTimestamp(latestTimestamp)
      : null,
    firstTimestamp,
    latestTimestamp,
    urls,
  };
}

/**
 * Executes a Wayback Machine CDX API recon query server-side with timeout and
 * graceful offline / empty-result handling.
 */
export async function runWaybackArchiveRecon(params: {
  url?: unknown;
  domain?: unknown;
  limit?: number;
  timeoutMs?: number;
  retryDelayMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<ArchiveReconResult> {
  const {
    url,
    domain,
    limit = 100,
    timeoutMs = 30_000,
    retryDelayMs = 1_000,
    fetchImpl = fetch,
  } = params;

  const sanitized = sanitizeArchiveTarget(url, domain);
  if (!sanitized.valid) {
    throw new ArchiveReconError(sanitized.error, 400, 'INVALID_TARGET');
  }

  const cdxUrl = buildArchiveReconCdxUrl(sanitized.target, limit);

  let res: Response | null = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      res = await fetchImpl(cdxUrl, {
        method: 'GET',
        headers: {
          'User-Agent': ARCHIVE_USER_AGENT,
          Accept: 'application/json',
        },
        signal: controller.signal,
      });

      if (attempt === 0 && res.status === 504) {
        try {
          await res.body?.cancel();
        } catch {
          // ignore cancel error
        }
        clearTimeout(timer);
        if (retryDelayMs > 0) {
          await new Promise((resolve) => setTimeout(resolve, retryDelayMs));
        }
        continue;
      }
      break;
    } catch (error) {
      const isAbort = error instanceof Error && error.name === 'AbortError';
      if (attempt === 0 && isAbort) {
        clearTimeout(timer);
        if (retryDelayMs > 0) {
          await new Promise((resolve) => setTimeout(resolve, retryDelayMs));
        }
        continue;
      }
      throw new ArchiveReconError(
        isAbort
          ? `Wayback Machine CDX API timed out after ${Math.round(timeoutMs / 1000)}s.`
          : 'Network error contacting Internet Archive Wayback Machine.',
        504,
        isAbort ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_NETWORK_ERROR',
      );
    } finally {
      clearTimeout(timer);
    }
  }

  if (!res) {
    throw new ArchiveReconError(
      `Wayback Machine CDX API timed out after ${Math.round(timeoutMs / 1000)}s.`,
      504,
      'UPSTREAM_TIMEOUT',
    );
  }

  const rawText = await res.text().catch(() => '');
  const contentType = (res.headers.get('content-type') || '').toLowerCase();

  if (
    res.status === 503 ||
    /temporarily offline/i.test(rawText)
  ) {
    throw new ArchiveReconError(
      'Internet Archive Wayback Machine is temporarily offline (HTTP 503). Retry shortly.',
      503,
      'ARCHIVE_TEMPORARILY_OFFLINE',
    );
  }

  if (res.status === 429) {
    throw new ArchiveReconError(
      'Wayback Machine CDX API rate limit reached (HTTP 429). Wait briefly and retry.',
      429,
      'ARCHIVE_RATE_LIMITED',
    );
  }

  if (res.status === 404) {
    return parseArchiveReconCdxResponse([], sanitized.target);
  }

  if (!res.ok) {
    throw new ArchiveReconError(
      `Wayback Machine CDX API returned HTTP ${res.status}.`,
      502,
      'UPSTREAM_ERROR',
    );
  }

  if (!rawText.trim()) {
    return parseArchiveReconCdxResponse([], sanitized.target);
  }

  if (contentType.includes('text/html') && !rawText.trim().startsWith('[')) {
    throw new ArchiveReconError(
      'Wayback Machine returned an HTML error page instead of CDX JSON.',
      503,
      'ARCHIVE_TEMPORARILY_OFFLINE',
    );
  }

  let json: unknown;
  try {
    json = JSON.parse(rawText);
  } catch {
    throw new ArchiveReconError(
      'Wayback Machine CDX API returned malformed JSON.',
      502,
      'UPSTREAM_INVALID_JSON',
    );
  }

  return parseArchiveReconCdxResponse(json, sanitized.target);
}

/**
 * Builds the LLM historical infrastructure analysis prompt from Wayback CDX results.
 */
export function buildArchiveHistoryPrompt(result: ArchiveReconResult): string {
  const sample = result.urls.slice(0, 60);
  const lines: string[] = [
    "Based on this list of historical URLs from the Wayback Machine, what can we infer about the target's past infrastructure? Look for exposed admin panels, old staging environments, deprecated file types, or leaked internal paths that are no longer active but might still be vulnerable.",
    '',
    `Target: ${result.target}`,
    `Total Unique Archived URLs: ${result.totalUniqueUrls}`,
    `First Capture: ${result.firstCaptureDate ?? 'N/A'}`,
    `Latest Capture: ${result.latestCaptureDate ?? 'N/A'}`,
    '',
    `Historical URLs (${sample.length} of ${result.urls.length}):`,
  ];

  for (const item of sample) {
    lines.push(
      `- [${item.formattedDate}] (${item.statusCode}, ${item.mimeType}) ${item.originalUrl}`,
    );
  }

  lines.push(
    '',
    'Keep the analysis concise, structured, and strictly grounded in the observed historical URLs and capture timeline.',
  );

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/archive-recon`.
 */
export async function runBackendArchiveRecon(params: {
  target: string;
  fetchImpl?: typeof fetch;
}): Promise<ArchiveReconResult> {
  const target = params.target.trim();
  if (!target) {
    throw new Error('Enter a domain or URL to query the Wayback Machine.');
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 25_000);

  let res: Response;
  try {
    res = await fetchFn(ARCHIVE_RECON_ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: target, domain: target }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new Error(
      isAbort
        ? 'Wayback Machine recon request timed out after 25s.'
        : error instanceof Error
          ? `Network error contacting archive recon endpoint: ${error.message}`
          : 'Network error contacting archive recon endpoint.',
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
        : `Wayback Machine recon failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  return json as ArchiveReconResult;
}

/**
 * Legacy helper calling `POST /api/osint/archive` (retained for backwards compatibility).
 */
export async function runArchiveCheck(params: {
  url: string;
  fetchImpl?: typeof fetch;
}): Promise<ArchiveCheckResponse> {
  const url = params.url.trim();
  if (!url) {
    throw new Error('Enter a URL or domain, or connect a Chat / OCR node.');
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 35_000);

  let response: Response;
  try {
    response = await fetchFn(SERVER_ARCHIVE_ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    if (isAbort) {
      throw new Error('Wayback Machine lookup timed out after 35s.');
    }
    throw new Error(
      error instanceof Error
        ? `Network error contacting archive proxy: ${error.message}`
        : 'Network error contacting archive proxy.',
    );
  } finally {
    clearTimeout(timer);
  }

  const payload = (await response.json().catch(() => null)) as
    | (Partial<ArchiveCheckResponse> & { error?: unknown; message?: unknown })
    | null;

  if (!response.ok) {
    const errMsg =
      (payload && typeof payload.error === 'string' && payload.error.trim()) ||
      (payload && typeof payload.message === 'string' && payload.message.trim()) ||
      `Wayback archive lookup failed with HTTP ${response.status}.`;
    throw new Error(errMsg);
  }

  return {
    url: typeof payload?.url === 'string' ? payload.url : url,
    snapshots: Array.isArray(payload?.snapshots) ? payload.snapshots : [],
  };
}
