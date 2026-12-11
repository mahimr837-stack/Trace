export type CveSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';

export interface CveRecord {
  id: string;
  description: string;
  baseScore: number | null;
  baseSeverity: CveSeverity;
  published?: string | null;
  nvdUrl: string;
}

export const NVD_CVE_API_BASE =
  'https://services.nvd.nist.gov/rest/json/cves/2.0';
export const CVE_SEARCH_ENDPOINT = '/api/osint/cve-search';
export const CVE_USER_AGENT = 'Mozilla/5.0 (compatible; Traceboard-OSINT/1.0)';
export const MAX_CVE_RESULTS = 10;
export const MAX_CVE_QUERY_LENGTH = 200;

export const CVE_ANALYSIS_PROMPT =
  'Based on these CVEs, assess the overall security risk of this software version. Are these vulnerabilities remotely exploitable? Do any of them have public proof-of-concepts (PoCs) or known exploits in the wild? What is the immediate remediation advice?';

export class CveSearchError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'CveSearchError';
    this.status = status;
    this.code = code;
  }
}

export function sanitizeCveQuery(
  rawQuery: unknown,
): { valid: true; query: string } | { valid: false; error: string } {
  const query = typeof rawQuery === 'string' ? rawQuery.trim() : '';

  if (!query) {
    return {
      valid: false,
      error: 'Enter a software name and version (e.g., Apache 2.4.49).',
    };
  }

  if (query.length > MAX_CVE_QUERY_LENGTH) {
    return {
      valid: false,
      error: `Query must be ${MAX_CVE_QUERY_LENGTH} characters or fewer.`,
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

export function buildNvdCveSearchUrl(
  query: string,
  resultsPerPage = MAX_CVE_RESULTS,
): string {
  return `${NVD_CVE_API_BASE}?keywordSearch=${encodeURIComponent(query.trim())}&resultsPerPage=${resultsPerPage}`;
}

export function buildNvdDetailUrl(cveId: string): string {
  return `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveId.trim())}`;
}

export function normalizeCveSeverity(
  rawSeverity: unknown,
  baseScore: number | null,
): CveSeverity {
  if (typeof rawSeverity === 'string') {
    const upper = rawSeverity.trim().toUpperCase();
    if (
      upper === 'CRITICAL' ||
      upper === 'HIGH' ||
      upper === 'MEDIUM' ||
      upper === 'LOW'
    ) {
      return upper;
    }
  }

  if (typeof baseScore === 'number' && Number.isFinite(baseScore)) {
    if (baseScore >= 9.0) return 'CRITICAL';
    if (baseScore >= 7.0) return 'HIGH';
    if (baseScore >= 4.0) return 'MEDIUM';
    if (baseScore > 0) return 'LOW';
  }

  return 'UNKNOWN';
}

function extractCvssMetrics(metricsObj: unknown): {
  baseScore: number | null;
  baseSeverity: CveSeverity;
} {
  if (!metricsObj || typeof metricsObj !== 'object') {
    return { baseScore: null, baseSeverity: 'UNKNOWN' };
  }

  const metrics = metricsObj as Record<string, unknown>;
  const metricLists = [
    metrics.cvssMetricV31,
    metrics.cvssMetricV30,
    metrics.cvssMetricV40,
    metrics.cvssMetricV2,
  ];

  for (const list of metricLists) {
    if (!Array.isArray(list) || list.length === 0) continue;
    const first = list[0];
    if (!first || typeof first !== 'object') continue;
    const entry = first as {
      cvssData?: { baseScore?: unknown; baseSeverity?: unknown };
      baseSeverity?: unknown;
    };
    const scoreRaw = entry.cvssData?.baseScore;
    const baseScore =
      typeof scoreRaw === 'number' && Number.isFinite(scoreRaw)
        ? Math.round(scoreRaw * 10) / 10
        : null;
    const rawSeverity = entry.cvssData?.baseSeverity ?? entry.baseSeverity;
    const baseSeverity = normalizeCveSeverity(rawSeverity, baseScore);
    if (baseScore !== null || baseSeverity !== 'UNKNOWN') {
      return { baseScore, baseSeverity };
    }
  }

  return { baseScore: null, baseSeverity: 'UNKNOWN' };
}

function extractEnglishDescription(descriptions: unknown): string {
  if (!Array.isArray(descriptions) || descriptions.length === 0) {
    return 'No description available.';
  }

  const english = descriptions.find(
    (d) =>
      d &&
      typeof d === 'object' &&
      (d as { lang?: unknown }).lang === 'en' &&
      typeof (d as { value?: unknown }).value === 'string' &&
      (d as { value: string }).value.trim().length > 0,
  ) as { value: string } | undefined;

  if (english) return english.value.trim();

  const first = descriptions.find(
    (d) =>
      d &&
      typeof d === 'object' &&
      typeof (d as { value?: unknown }).value === 'string' &&
      (d as { value: string }).value.trim().length > 0,
  ) as { value: string } | undefined;

  return first ? first.value.trim() : 'No description available.';
}

/**
 * Parses a NIST NVD v2.0 JSON response into a normalized array of `CveRecord` items.
 */
export function parseNvdCveResponse(
  json: unknown,
  limit = MAX_CVE_RESULTS,
): CveRecord[] {
  if (!json || typeof json !== 'object') return [];
  const vulnerabilities = (json as { vulnerabilities?: unknown }).vulnerabilities;
  if (!Array.isArray(vulnerabilities)) return [];

  const records: CveRecord[] = [];
  const seenIds = new Set<string>();

  for (const wrapper of vulnerabilities) {
    if (records.length >= limit) break;
    if (!wrapper || typeof wrapper !== 'object') continue;
    const cve = (wrapper as { cve?: unknown }).cve;
    if (!cve || typeof cve !== 'object') continue;

    const entry = cve as Record<string, unknown>;
    const id = typeof entry.id === 'string' ? entry.id.trim() : '';
    if (!id || seenIds.has(id)) continue;
    seenIds.add(id);

    const description = extractEnglishDescription(entry.descriptions);
    const { baseScore, baseSeverity } = extractCvssMetrics(entry.metrics);
    const published =
      typeof entry.published === 'string' && entry.published.trim()
        ? entry.published.trim().slice(0, 10)
        : null;

    records.push({
      id,
      description,
      baseScore,
      baseSeverity,
      published,
      nvdUrl: buildNvdDetailUrl(id),
    });
  }

  return records;
}

/**
 * Queries the NIST NVD v2.0 CVE API for a software keyword/version.
 */
export async function runNvdCveSearch(params: {
  query: string;
  resultsPerPage?: number;
  timeoutMs?: number;
  apiKey?: string;
  fetchImpl?: typeof fetch;
}): Promise<CveRecord[]> {
  const sanitized = sanitizeCveQuery(params.query);
  if (!sanitized.valid) {
    throw new CveSearchError(sanitized.error, 400, 'INVALID_QUERY');
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const resultsPerPage = params.resultsPerPage ?? MAX_CVE_RESULTS;
  const timeoutMs = params.timeoutMs ?? 12_000;
  const url = buildNvdCveSearchUrl(sanitized.query, resultsPerPage);

  const headers: Record<string, string> = {
    'User-Agent': CVE_USER_AGENT,
    Accept: 'application/json',
  };
  if (params.apiKey && params.apiKey.trim()) {
    headers.apiKey = params.apiKey.trim();
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetchFn(url, {
      method: 'GET',
      headers,
      signal: controller.signal,
    });

    if (response.status === 403 || response.status === 429) {
      throw new CveSearchError(
        'NIST NVD API rate limit reached (5 requests per 30 seconds without an API key). Wait briefly and try again.',
        429,
        'NVD_RATE_LIMITED',
      );
    }

    if (response.status === 404) {
      return [];
    }

    if (!response.ok) {
      throw new CveSearchError(
        `NIST NVD API returned HTTP ${response.status}.`,
        response.status >= 500 ? 502 : response.status,
        'UPSTREAM_ERROR',
      );
    }

    const json = (await response.json().catch(() => null)) as unknown;
    if (!json || typeof json !== 'object') {
      return [];
    }

    return parseNvdCveResponse(json, resultsPerPage);
  } catch (error) {
    if (error instanceof CveSearchError) {
      throw error;
    }
    if (error instanceof Error && error.name === 'AbortError') {
      throw new CveSearchError(
        `NIST NVD CVE search timed out after ${timeoutMs}ms.`,
        504,
        'UPSTREAM_TIMEOUT',
      );
    }
    throw new CveSearchError(
      error instanceof Error ? error.message : 'NIST NVD CVE search failed.',
      502,
      'UPSTREAM_FETCH_FAILED',
    );
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Builds the LLM vulnerability risk & remediation prompt from the top 5 CVEs.
 */
export function buildCveRiskPrompt(params: {
  query: string;
  cves: CveRecord[];
}): string {
  const topCves = params.cves.slice(0, 5);
  const lines = [
    CVE_ANALYSIS_PROMPT,
    '',
    `Target Software / Query: ${params.query}`,
    `Total Matching CVEs Returned: ${params.cves.length} (showing top ${topCves.length}):`,
  ];

  for (const [idx, cve] of topCves.entries()) {
    const scoreStr =
      cve.baseScore !== null ? cve.baseScore.toFixed(1) : 'N/A';
    lines.push(
      '',
      `${idx + 1}. ${cve.id} [CVSS: ${scoreStr} | ${cve.baseSeverity}]`,
      `   ${cve.description}`,
    );
  }

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/cve-search`.
 */
export async function runBackendCveSearch(params: {
  query: string;
  fetchImpl?: typeof fetch;
}): Promise<CveRecord[]> {
  const sanitized = sanitizeCveQuery(params.query);
  if (!sanitized.valid) {
    throw new Error(sanitized.error);
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const response = await fetchFn(CVE_SEARCH_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ query: sanitized.query }),
  });

  const payload = (await response.json().catch(() => null)) as
    | CveRecord[]
    | { error?: string }
    | null;

  if (!response.ok) {
    const message =
      payload && !Array.isArray(payload) && typeof payload.error === 'string'
        ? payload.error
        : `CVE search failed (HTTP ${response.status}).`;
    throw new Error(message);
  }

  if (!Array.isArray(payload)) {
    return [];
  }

  return payload.filter(
    (item): item is CveRecord =>
      Boolean(item) &&
      typeof item === 'object' &&
      typeof item.id === 'string' &&
      typeof item.description === 'string',
  );
}
