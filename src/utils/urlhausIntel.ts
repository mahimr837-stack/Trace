export const URLHAUS_URL_API_ENDPOINT = 'https://urlhaus-api.abuse.ch/v1/url/';
export const URLHAUS_HOST_API_ENDPOINT =
  'https://urlhaus-api.abuse.ch/v1/host/';
export const MAX_URLHAUS_ENTRIES = 10;

export type UrlhausQueryType = 'url' | 'host';
export type UrlhausUrlStatus = 'online' | 'offline' | 'unknown';

export interface UrlhausEntry {
  id: string | null;
  url: string;
  status: UrlhausUrlStatus;
  threat: string | null;
  dateAdded: string | null;
  tags: string[];
  urlhausReference: string | null;
}

export interface UrlhausIntelResult {
  query: string;
  type: UrlhausQueryType;
  queryStatus: 'ok' | 'no_results';
  urlCount: number;
  threat: string | null;
  tags: string[];
  dateAdded: string | null;
  status: UrlhausUrlStatus;
  urlhausReference: string | null;
  blacklists: Record<string, string>;
  entries: UrlhausEntry[];
}

export class UrlhausIntelError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'UrlhausIntelError';
    this.status = status;
    this.code = code;
  }
}

const IPV4_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const HOSTNAME_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

export function sanitizeUrlhausQuery(
  rawQuery: unknown,
  rawType: unknown,
):
  | { valid: true; query: string; type: UrlhausQueryType }
  | { valid: false; error: string } {
  if (rawType !== 'url' && rawType !== 'host') {
    return {
      valid: false,
      error: 'Query type must be either "url" or "host".',
    };
  }

  const trimmed = typeof rawQuery === 'string' ? rawQuery.trim() : '';
  if (!trimmed) {
    return {
      valid: false,
      error:
        rawType === 'url'
          ? 'Enter a URL to check against URLhaus (e.g., http://example.com/payload.exe).'
          : 'Enter a host (IP or domain) to check against URLhaus (e.g., example.com or 1.2.3.4).',
    };
  }

  if (/\s/.test(trimmed)) {
    return {
      valid: false,
      error: 'Query must not contain spaces.',
    };
  }

  if (rawType === 'url') {
    const candidate = /^https?:\/\//i.test(trimmed)
      ? trimmed
      : `http://${trimmed}`;
    try {
      const parsed = new URL(candidate);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return {
          valid: false,
          error: 'URL must use http:// or https://.',
        };
      }
      if (!parsed.hostname) {
        return {
          valid: false,
          error: 'Enter a valid URL with a hostname.',
        };
      }
      return { valid: true, query: parsed.toString(), type: 'url' };
    } catch {
      return {
        valid: false,
        error: 'Enter a valid http:// or https:// URL.',
      };
    }
  }

  // type === 'host'
  let candidate = trimmed;
  if (/^https?:\/\//i.test(candidate)) {
    try {
      candidate = new URL(candidate).hostname;
    } catch {
      return {
        valid: false,
        error: 'Enter a valid domain name or IP address.',
      };
    }
  } else {
    candidate = candidate.split(/[/?#]/)[0] ?? '';
    // Strip trailing port on IPv4 or domain (leave IPv6 bracket/colons intact if applicable)
    if (!candidate.includes(']') && candidate.split(':').length === 2) {
      candidate = candidate.split(':')[0] ?? '';
    }
  }

  candidate = candidate.replace(/\.+$/, '').toLowerCase();
  if (!candidate) {
    return {
      valid: false,
      error: 'Enter a valid domain name or IP address.',
    };
  }

  if (!IPV4_RE.test(candidate) && !HOSTNAME_RE.test(candidate)) {
    return {
      valid: false,
      error:
        'Host must be a valid IPv4 address or domain name (e.g., 192.0.2.1 or evil.example.com).',
    };
  }

  return { valid: true, query: candidate, type: 'host' };
}

export function buildUrlhausEndpoint(type: UrlhausQueryType): string {
  return type === 'url'
    ? URLHAUS_URL_API_ENDPOINT
    : URLHAUS_HOST_API_ENDPOINT;
}

export function buildUrlhausFormBody(
  query: string,
  type: UrlhausQueryType,
): string {
  const params = new URLSearchParams();
  params.set(type === 'url' ? 'url' : 'host', query);
  return params.toString();
}

function normalizeUrlStatus(value: unknown): UrlhausUrlStatus {
  if (typeof value !== 'string') return 'unknown';
  const lower = value.trim().toLowerCase();
  if (lower === 'online') return 'online';
  if (lower === 'offline') return 'offline';
  return 'unknown';
}

function normalizeString(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function normalizeTags(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of value) {
    if (typeof item !== 'string') continue;
    const trimmed = item.trim();
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(trimmed);
    }
  }
  return out;
}

function normalizeBlacklists(value: unknown): Record<string, string> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
  const result: Record<string, string> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (typeof v === 'string' && v.trim()) {
      result[k] = v.trim();
    }
  }
  return result;
}

function parsePositiveInt(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0) {
    return Math.floor(value);
  }
  if (typeof value === 'string' && /^\d+$/.test(value.trim())) {
    return Number.parseInt(value.trim(), 10);
  }
  return null;
}

export function parseUrlhausResponse(
  payload: unknown,
  query: string,
  type: UrlhausQueryType,
): UrlhausIntelResult {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new UrlhausIntelError(
      'URLhaus returned an invalid response payload.',
      502,
      'INVALID_UPSTREAM_RESPONSE',
    );
  }

  const record = payload as Record<string, unknown>;
  const rawStatus =
    typeof record.query_status === 'string'
      ? record.query_status.trim().toLowerCase()
      : '';

  if (rawStatus === 'no_results') {
    return {
      query,
      type,
      queryStatus: 'no_results',
      urlCount: 0,
      threat: null,
      tags: [],
      dateAdded: null,
      status: 'unknown',
      urlhausReference: null,
      blacklists: {},
      entries: [],
    };
  }

  if (rawStatus === 'invalid_url' || rawStatus === 'invalid_host') {
    throw new UrlhausIntelError(
      `URLhaus rejected the ${type} query (${rawStatus}).`,
      400,
      'INVALID_QUERY',
    );
  }

  if (rawStatus !== 'ok') {
    throw new UrlhausIntelError(
      `Unexpected URLhaus query_status: ${rawStatus || 'missing'}.`,
      502,
      'INVALID_UPSTREAM_RESPONSE',
    );
  }

  const blacklists = normalizeBlacklists(record.blacklists);
  const urlhausReference = normalizeString(record.urlhaus_reference);

  if (type === 'url') {
    const rawTags = normalizeTags(record.tags);
    const seenTags = new Set(rawTags.map((t) => t.toLowerCase()));
    const mergedTags = [...rawTags];

    // Also include malware family signatures reported inside payloads[]
    if (Array.isArray(record.payloads)) {
      for (const p of record.payloads) {
        if (!p || typeof p !== 'object') continue;
        const sig = normalizeString((p as Record<string, unknown>).signature);
        if (sig && !seenTags.has(sig.toLowerCase())) {
          seenTags.add(sig.toLowerCase());
          mergedTags.push(sig);
        }
      }
    }

    const entryUrl = normalizeString(record.url) ?? query;
    const status = normalizeUrlStatus(record.url_status);
    const threat = normalizeString(record.threat);
    const dateAdded = normalizeString(record.date_added);
    const entryId =
      typeof record.id === 'string' || typeof record.id === 'number'
        ? String(record.id)
        : null;

    return {
      query,
      type,
      queryStatus: 'ok',
      urlCount: 1,
      threat,
      tags: mergedTags,
      dateAdded,
      status,
      urlhausReference,
      blacklists,
      entries: [
        {
          id: entryId,
          url: entryUrl,
          status,
          threat,
          dateAdded,
          tags: mergedTags,
          urlhausReference,
        },
      ],
    };
  }

  // type === 'host'
  const rawUrls = Array.isArray(record.urls) ? record.urls : [];
  const entries: UrlhausEntry[] = [];
  const seenTags = new Set<string>();
  const aggregatedTags: string[] = [];
  let primaryThreat: string | null = null;
  let latestDateAdded: string | null = null;
  let anyOnline = false;
  let anyOffline = false;

  for (const item of rawUrls) {
    if (!item || typeof item !== 'object') continue;
    const u = item as Record<string, unknown>;
    const entryUrl = normalizeString(u.url);
    const entryStatus = normalizeUrlStatus(u.url_status);
    const entryThreat = normalizeString(u.threat);
    const entryDate = normalizeString(u.date_added);
    const entryTags = normalizeTags(u.tags);
    const entryRef = normalizeString(u.urlhaus_reference);
    const entryId =
      typeof u.id === 'string' || typeof u.id === 'number'
        ? String(u.id)
        : null;

    if (entryStatus === 'online') anyOnline = true;
    if (entryStatus === 'offline') anyOffline = true;
    if (!primaryThreat && entryThreat) primaryThreat = entryThreat;
    if (!latestDateAdded && entryDate) latestDateAdded = entryDate;

    for (const tag of entryTags) {
      const key = tag.toLowerCase();
      if (!seenTags.has(key)) {
        seenTags.add(key);
        aggregatedTags.push(tag);
      }
    }

    if (entryUrl && entries.length < MAX_URLHAUS_ENTRIES) {
      entries.push({
        id: entryId,
        url: entryUrl,
        status: entryStatus,
        threat: entryThreat,
        dateAdded: entryDate,
        tags: entryTags,
        urlhausReference: entryRef,
      });
    }
  }

  const parsedCount = parsePositiveInt(record.url_count);
  const urlCount = parsedCount ?? rawUrls.length;
  const dateAdded = latestDateAdded ?? normalizeString(record.firstseen);
  const overallStatus: UrlhausUrlStatus = anyOnline
    ? 'online'
    : anyOffline
      ? 'offline'
      : 'unknown';

  return {
    query,
    type,
    queryStatus: 'ok',
    urlCount,
    threat: primaryThreat,
    tags: aggregatedTags,
    dateAdded,
    status: overallStatus,
    urlhausReference,
    blacklists,
    entries,
  };
}

export async function runUrlhausIntel(params: {
  query: string;
  type: UrlhausQueryType;
  timeoutMs?: number;
  authKey?: string;
  fetchImpl?: typeof fetch;
}): Promise<UrlhausIntelResult> {
  const {
    query,
    type,
    timeoutMs = 10_000,
    authKey,
    fetchImpl = fetch,
  } = params;

  const endpoint = buildUrlhausEndpoint(type);
  const body = buildUrlhausFormBody(query, type);

  const headers: Record<string, string> = {
    'Content-Type': 'application/x-www-form-urlencoded',
    Accept: 'application/json',
    'User-Agent': 'Trace-OSINT/1.0',
  };
  const trimmedAuthKey = typeof authKey === 'string' ? authKey.trim() : '';
  if (trimmedAuthKey) {
    headers['Auth-Key'] = trimmedAuthKey;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let upstreamRes: Response;
  try {
    upstreamRes = await fetchImpl(endpoint, {
      method: 'POST',
      headers,
      body,
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    if (isAbort) {
      throw new UrlhausIntelError(
        `URLhaus API request timed out after ${Math.round(timeoutMs / 1000)}s.`,
        504,
        'URLHAUS_TIMEOUT',
      );
    }
    throw new UrlhausIntelError(
      error instanceof Error
        ? `Failed to reach URLhaus API: ${error.message}`
        : 'Failed to reach URLhaus API.',
      502,
      'URLHAUS_NETWORK_ERROR',
    );
  } finally {
    clearTimeout(timer);
  }

  if (upstreamRes.status === 401 || upstreamRes.status === 403) {
    throw new UrlhausIntelError(
      'URLhaus API requires an Auth-Key (HTTP 401). Register a free key at https://auth.abuse.ch/ and set URLHAUS_AUTH_KEY in .env.',
      401,
      'URLHAUS_AUTH_REQUIRED',
    );
  }

  if (upstreamRes.status === 429) {
    throw new UrlhausIntelError(
      'URLhaus API rate limit exceeded (HTTP 429). Wait briefly and retry.',
      429,
      'URLHAUS_RATE_LIMITED',
    );
  }

  if (!upstreamRes.ok) {
    throw new UrlhausIntelError(
      `URLhaus API returned HTTP ${upstreamRes.status}.`,
      502,
      'URLHAUS_UPSTREAM_ERROR',
    );
  }

  let json: unknown;
  try {
    json = await upstreamRes.json();
  } catch {
    throw new UrlhausIntelError(
      'URLhaus API returned non-JSON data.',
      502,
      'INVALID_UPSTREAM_RESPONSE',
    );
  }

  return parseUrlhausResponse(json, query, type);
}

export const URLHAUS_THREAT_PROMPT =
  'Based on this URLhaus data, assess the danger. What specific malware family is associated with this URL/host? Is it currently online and actively serving payloads? What are the indicators of compromise (IOCs) an analyst should look for if a user visited this link?';

export function buildUrlhausThreatPrompt(result: UrlhausIntelResult): string {
  const payload = {
    query: result.query,
    type: result.type,
    queryStatus: result.queryStatus,
    urlCount: result.urlCount,
    status: result.status,
    threat: result.threat,
    tags: result.tags,
    dateAdded: result.dateAdded,
    blacklists: result.blacklists,
    entries: result.entries.slice(0, 5).map((e) => ({
      url: e.url,
      status: e.status,
      threat: e.threat,
      dateAdded: e.dateAdded,
      tags: e.tags,
    })),
  };

  return `${URLHAUS_THREAT_PROMPT}\n\nURLhaus Telemetry (JSON):\n\`\`\`json\n${JSON.stringify(payload, null, 2)}\n\`\`\``;
}

export async function runBackendUrlhausIntel(params: {
  query: string;
  type: UrlhausQueryType;
  fetchImpl?: typeof fetch;
}): Promise<UrlhausIntelResult> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);

  let res: Response;
  try {
    res = await fetchFn('/api/osint/urlhaus-intel', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: params.query, type: params.type }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new Error(
      isAbort
        ? 'URLhaus lookup timed out after 15s.'
        : error instanceof Error
          ? `Network error contacting URLhaus endpoint: ${error.message}`
          : 'Network error contacting URLhaus endpoint.',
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
        : `URLhaus lookup failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  return json as UrlhausIntelResult;
}
