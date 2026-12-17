import type { IntelConfidence, IntelMetadata } from '../types/osint';
import type {
  IdentityCorrelationResult,
} from './identityCorrelation';

export interface IdentityAvatarFetchFailure {
  site: string;
  avatarUrl: string;
  reason: string;
}

export type IdentityQueryType = 'username' | 'email';

export type SherlockResultStatus =
  | 'FOUND'
  | 'BLOCKED'
  | 'UNKNOWN'
  | 'NOT_FOUND';

export interface IdentitySearchResultItem {
  site: string;
  /** Kept alongside `site` for backward compatibility with saved canvas projects & dossiers. */
  platform: string;
  url: string;
  status: SherlockResultStatus | 'found' | 'not_found';
  confidence?: IntelConfidence;
  httpStatus?: number;
  reason?: string;
}

export interface IdentityScanSummary {
  found: number;
  blocked: number;
  notFound: number;
  unknown: number;
  total: number;
}

export interface IdentityScanResponse {
  query: string;
  summary: IdentityScanSummary;
  durationMs?: number;
  metadata?: IntelMetadata;
  correlation?: IdentityCorrelationResult;
  avatarFetchFailures?: IdentityAvatarFetchFailure[];
  results: IdentitySearchResultItem[];
}

const SAFE_USERNAME_RE = /^[A-Za-z0-9._-]{1,64}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function normalizeIdentityStatus(
  status: IdentitySearchResultItem['status'] | string | undefined,
): SherlockResultStatus {
  const upper = String(status ?? '').toUpperCase();
  if (upper === 'FOUND') return 'FOUND';
  if (upper === 'BLOCKED') return 'BLOCKED';
  if (upper === 'NOT_FOUND') return 'NOT_FOUND';
  return 'UNKNOWN';
}

export function isIdentityResultFound(item: IdentitySearchResultItem): boolean {
  return normalizeIdentityStatus(item.status) === 'FOUND';
}

export function isIdentityResultBlocked(
  item: IdentitySearchResultItem,
): boolean {
  return normalizeIdentityStatus(item.status) === 'BLOCKED';
}

export function getIdentityResultSiteName(
  item: IdentitySearchResultItem,
): string {
  return item.site || item.platform || 'Unknown Site';
}

export function computeIdentityScanSummary(
  results: readonly IdentitySearchResultItem[],
): IdentityScanSummary {
  const summary: IdentityScanSummary = {
    found: 0,
    blocked: 0,
    notFound: 0,
    unknown: 0,
    total: results.length,
  };
  for (const item of results) {
    const norm = normalizeIdentityStatus(item.status);
    if (norm === 'FOUND') summary.found += 1;
    else if (norm === 'BLOCKED') summary.blocked += 1;
    else if (norm === 'NOT_FOUND') summary.notFound += 1;
    else summary.unknown += 1;
  }
  return summary;
}

export function sanitizeIdentityQuery(
  rawQuery: string,
  type: IdentityQueryType,
): {
  valid: boolean;
  normalized: string;
  derivedHandle: string;
  error?: string;
} {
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

/**
 * Builds the LLM footprint synthesis prompt using ONLY FOUND and BLOCKED results
 * (excluding NOT_FOUND and UNKNOWN to save tokens and highlight WAF-inconclusive sites).
 */
export function buildIdentityFootprintPrompt(params: {
  query: string;
  type: IdentityQueryType;
  results: IdentitySearchResultItem[];
}): string {
  const foundHits = params.results.filter(isIdentityResultFound);
  const blockedHits = params.results.filter(isIdentityResultBlocked);

  const lines: string[] = [
    "Based on the platforms where this username/email was discovered, what can we infer about the target's persona, interests, profession, or likely geographic region? Note any patterns in the platforms they chose to use.",
    '',
    `Target (${params.type}): ${params.query}`,
    `Total Sites Checked: ${params.results.length}`,
    '',
    `Found Registrations (${foundHits.length} matched — note that a username match is not standalone identity confirmation):`,
  ];

  if (foundHits.length === 0) {
    lines.push('- (none)');
  } else {
    for (const hit of foundHits) {
      lines.push(`- ${getIdentityResultSiteName(hit)}: ${hit.url}`);
    }
  }

  if (blockedHits.length > 0) {
    lines.push(
      '',
      `Blocked / Inconclusive Sites (${blockedHits.length} returned HTTP 403/429 or WAF/CAPTCHA — unverified, do NOT treat as confirmed or negative, but note any high-value platforms worth manual verification):`,
    );
    for (const hit of blockedHits) {
      lines.push(`- ${getIdentityResultSiteName(hit)}: ${hit.url}`);
    }
  }

  lines.push(
    '',
    'Keep the assessment concise, structured, and strictly grounded in the FOUND registrations (while briefly noting any relevant BLOCKED platforms that warrant manual verification) without overstating certainty.',
  );

  return lines.join('\n');
}

function normalizeRawResultItem(raw: unknown): IdentitySearchResultItem | null {
  if (!raw || typeof raw !== 'object') return null;
  const record = raw as Record<string, unknown>;
  const siteName =
    typeof record.site === 'string' && record.site.trim()
      ? record.site.trim()
      : typeof record.platform === 'string' && record.platform.trim()
        ? record.platform.trim()
        : '';
  const url = typeof record.url === 'string' ? record.url : '';
  if (!siteName || !url) return null;

  const status = normalizeIdentityStatus(
    typeof record.status === 'string' ? record.status : undefined,
  );
  const confidence: IntelConfidence =
    record.confidence === 'HIGH' ||
    record.confidence === 'MEDIUM' ||
    record.confidence === 'LOW'
      ? record.confidence
      : 'LOW';

  return {
    site: siteName,
    platform: siteName,
    url,
    status,
    confidence,
    ...(typeof record.httpStatus === 'number'
      ? { httpStatus: record.httpStatus }
      : {}),
    ...(typeof record.reason === 'string' ? { reason: record.reason } : {}),
  };
}

/**
 * Frontend client helper calling `POST /api/osint/identity-search`.
 * Allows up to 105s to accommodate the 90s server-side Sherlock scan budget.
 */
export async function runBackendIdentitySearch(params: {
  query: string;
  type: IdentityQueryType;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<IdentityScanResponse> {
  const fetchFn = params.fetchImpl ?? fetch;
  const timeoutMs = params.timeoutMs ?? 105_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const startedAt = Date.now();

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
      throw new Error(
        `Identity enumeration timed out after ${Math.round(timeoutMs / 1000)}s.`,
      );
    }
    throw new Error(
      error instanceof Error
        ? `Network error running identity enumeration: ${error.message}`
        : 'Network error running identity enumeration.',
    );
  } finally {
    clearTimeout(timer);
  }

  const elapsedMs = Math.max(0, Date.now() - startedAt);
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
    const results = json
      .map(normalizeRawResultItem)
      .filter((item): item is IdentitySearchResultItem => item !== null);
    return {
      query: params.query.trim(),
      summary: computeIdentityScanSummary(results),
      durationMs: elapsedMs,
      results,
    };
  }

  if (json && typeof json === 'object') {
    const payload = json as Record<string, unknown>;
    const rawResults = Array.isArray(payload.results) ? payload.results : [];
    const results = rawResults
      .map(normalizeRawResultItem)
      .filter((item): item is IdentitySearchResultItem => item !== null);
    const computedSummary = computeIdentityScanSummary(results);
    const rawSummary =
      payload.summary && typeof payload.summary === 'object'
        ? (payload.summary as Record<string, unknown>)
        : null;
    const summary: IdentityScanSummary = rawSummary
      ? {
          found:
            typeof rawSummary.found === 'number'
              ? rawSummary.found
              : computedSummary.found,
          blocked:
            typeof rawSummary.blocked === 'number'
              ? rawSummary.blocked
              : computedSummary.blocked,
          notFound:
            typeof rawSummary.notFound === 'number'
              ? rawSummary.notFound
              : computedSummary.notFound,
          unknown:
            typeof rawSummary.unknown === 'number'
              ? rawSummary.unknown
              : computedSummary.unknown,
          total:
            typeof rawSummary.total === 'number'
              ? rawSummary.total
              : computedSummary.total,
        }
      : computedSummary;

    const durationMs =
      typeof payload.durationMs === 'number' ? payload.durationMs : elapsedMs;

    const metadata =
      payload.metadata && typeof payload.metadata === 'object'
        ? (payload.metadata as IntelMetadata)
        : undefined;

    const correlation =
      payload.correlation && typeof payload.correlation === 'object'
        ? (payload.correlation as IdentityCorrelationResult)
        : undefined;

    const avatarFetchFailures = Array.isArray(payload.avatarFetchFailures)
      ? (payload.avatarFetchFailures as IdentityAvatarFetchFailure[])
      : undefined;

    return {
      query:
        typeof payload.query === 'string'
          ? payload.query
          : params.query.trim(),
      summary,
      durationMs,
      metadata,
      ...(correlation ? { correlation } : {}),
      ...(avatarFetchFailures ? { avatarFetchFailures } : {}),
      results,
    };
  }

  return {
    query: params.query.trim(),
    summary: { found: 0, blocked: 0, notFound: 0, unknown: 0, total: 0 },
    durationMs: elapsedMs,
    results: [],
  };
}
