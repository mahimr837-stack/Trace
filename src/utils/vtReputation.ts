import { readGlobalSettings } from './globalSettings';

export const VT_API_BASE = 'https://www.virustotal.com/api/v3';
export const MAX_VT_RESOLUTIONS = 10;

export type VtTargetType = 'domain' | 'ip';

export interface VtAnalysisStats {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  timeout: number;
}

export interface VtResolutionRecord {
  ipAddress: string | null;
  hostName: string | null;
  date: number | null;
  formattedDate: string | null;
  resolver: string | null;
}

export interface VtReputationResult {
  target: string;
  type: VtTargetType;
  reputation: number;
  lastAnalysisStats: VtAnalysisStats;
  asOwner: string | null;
  asn: number | null;
  country: string | null;
  resolutions: VtResolutionRecord[];
  vtWebUrl: string;
}

export class VtReputationError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'VtReputationError';
    this.status = status;
    this.code = code;
  }
}

const IPV4_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const DOMAIN_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

export function isValidVtIpv4(value: string): boolean {
  return IPV4_RE.test(value.trim());
}

export function sanitizeVtTarget(
  rawTarget: unknown,
  rawType: unknown,
):
  | { valid: true; target: string; type: VtTargetType }
  | { valid: false; error: string } {
  if (rawType !== 'domain' && rawType !== 'ip') {
    return {
      valid: false,
      error: 'Target type must be either "domain" or "ip".',
    };
  }

  let cleaned =
    typeof rawTarget === 'string' ? rawTarget.trim().toLowerCase() : '';
  if (!cleaned) {
    return {
      valid: false,
      error:
        rawType === 'ip'
          ? 'Enter an IPv4 address to check on VirusTotal (e.g., 8.8.8.8).'
          : 'Enter a domain name to check on VirusTotal (e.g., example.com).',
    };
  }

  if (/\s/.test(cleaned)) {
    return {
      valid: false,
      error: 'Target must not contain whitespace.',
    };
  }

  if (rawType === 'ip') {
    if (!IPV4_RE.test(cleaned)) {
      return {
        valid: false,
        error: 'Enter a valid IPv4 address (e.g., 1.1.1.1).',
      };
    }
    return { valid: true, target: cleaned, type: 'ip' };
  }

  if (/^https?:\/\//i.test(cleaned)) {
    try {
      cleaned = new URL(cleaned).hostname.toLowerCase();
    } catch {
      return {
        valid: false,
        error: 'Enter a valid domain name (e.g., example.com).',
      };
    }
  } else {
    cleaned = cleaned.split(/[/?#]/)[0] ?? '';
    cleaned = cleaned.replace(/:\d+$/, '');
  }
  cleaned = cleaned.replace(/^\.+|\.+$/g, '');

  if (!DOMAIN_RE.test(cleaned)) {
    return {
      valid: false,
      error: 'Enter a valid domain name (e.g., example.com).',
    };
  }

  return { valid: true, target: cleaned, type: 'domain' };
}

export function buildVtTargetUrls(
  target: string,
  type: VtTargetType,
): { detailUrl: string; resolutionsUrl: string; vtWebUrl: string } {
  const encoded = encodeURIComponent(target.trim());
  const apiSegment = type === 'domain' ? 'domains' : 'ip_addresses';
  const webSegment = type === 'domain' ? 'domain' : 'ip-address';
  const detailUrl = `${VT_API_BASE}/${apiSegment}/${encoded}`;
  return {
    detailUrl,
    resolutionsUrl: `${detailUrl}/resolutions?limit=${MAX_VT_RESOLUTIONS}`,
    vtWebUrl: `https://www.virustotal.com/gui/${webSegment}/${encoded}`,
  };
}

export function formatVtUnixDate(value: unknown): string | null {
  if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
    // Support seconds (standard VT format) or milliseconds
    const ms = value > 1e12 ? value : value * 1000;
    const d = new Date(ms);
    if (!Number.isNaN(d.getTime())) {
      return d.toISOString().slice(0, 10);
    }
  }
  if (typeof value === 'string' && value.trim()) {
    const trimmed = value.trim();
    if (/^\d+$/.test(trimmed)) {
      return formatVtUnixDate(Number(trimmed));
    }
    const d = new Date(trimmed);
    if (!Number.isNaN(d.getTime())) {
      return d.toISOString().slice(0, 10);
    }
  }
  return null;
}

function readNonNegativeInt(value: unknown): number {
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0) {
    return Math.floor(value);
  }
  return 0;
}

function readCleanString(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

export function parseVtTargetResponse(
  payload: unknown,
  target: string,
  type: VtTargetType,
): Omit<VtReputationResult, 'resolutions'> {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new VtReputationError(
      'VirusTotal returned an invalid response payload.',
      502,
      'INVALID_UPSTREAM_RESPONSE',
    );
  }

  const root = payload as Record<string, unknown>;
  const data =
    root.data && typeof root.data === 'object' && !Array.isArray(root.data)
      ? (root.data as Record<string, unknown>)
      : null;

  if (!data) {
    throw new VtReputationError(
      'VirusTotal response is missing data attributes.',
      502,
      'INVALID_UPSTREAM_RESPONSE',
    );
  }

  const attributes =
    data.attributes &&
    typeof data.attributes === 'object' &&
    !Array.isArray(data.attributes)
      ? (data.attributes as Record<string, unknown>)
      : {};

  const reputation =
    typeof attributes.reputation === 'number' &&
    Number.isFinite(attributes.reputation)
      ? Math.trunc(attributes.reputation)
      : 0;

  const rawStats =
    attributes.last_analysis_stats &&
    typeof attributes.last_analysis_stats === 'object' &&
    !Array.isArray(attributes.last_analysis_stats)
      ? (attributes.last_analysis_stats as Record<string, unknown>)
      : {};

  const lastAnalysisStats: VtAnalysisStats = {
    malicious: readNonNegativeInt(rawStats.malicious),
    suspicious: readNonNegativeInt(rawStats.suspicious),
    harmless: readNonNegativeInt(rawStats.harmless),
    undetected: readNonNegativeInt(rawStats.undetected),
    timeout: readNonNegativeInt(rawStats.timeout),
  };

  const asOwner = readCleanString(attributes.as_owner);
  const asn =
    typeof attributes.asn === 'number' && Number.isFinite(attributes.asn)
      ? Math.trunc(attributes.asn)
      : null;
  const country = readCleanString(attributes.country);
  const { vtWebUrl } = buildVtTargetUrls(target, type);

  return {
    target,
    type,
    reputation,
    lastAnalysisStats,
    asOwner,
    asn,
    country,
    vtWebUrl,
  };
}

export function parseVtResolutionsResponse(
  payload: unknown,
  maxCount = MAX_VT_RESOLUTIONS,
): VtResolutionRecord[] {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return [];
  }

  const root = payload as Record<string, unknown>;
  if (!Array.isArray(root.data)) {
    return [];
  }

  const out: VtResolutionRecord[] = [];
  for (const item of root.data) {
    if (out.length >= maxCount) break;
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;

    const record = item as Record<string, unknown>;
    const attrs =
      record.attributes &&
      typeof record.attributes === 'object' &&
      !Array.isArray(record.attributes)
        ? (record.attributes as Record<string, unknown>)
        : {};

    const ipAddress = readCleanString(attrs.ip_address);
    const hostName = readCleanString(attrs.host_name);
    if (!ipAddress && !hostName) continue;

    const rawDate =
      typeof attrs.date === 'number' && Number.isFinite(attrs.date)
        ? Math.trunc(attrs.date)
        : null;
    const formattedDate = formatVtUnixDate(attrs.date);
    const resolver = readCleanString(attrs.resolver);

    out.push({
      ipAddress,
      hostName,
      date: rawDate,
      formattedDate,
      resolver,
    });
  }

  return out;
}

export function formatVtResolutionLine(
  record: VtResolutionRecord,
  type: VtTargetType,
): string {
  const datePart = record.formattedDate ? ` on ${record.formattedDate}` : '';
  if (type === 'domain') {
    return `Resolved to ${record.ipAddress || 'unknown IP'}${datePart}`;
  }
  return `Resolved ${record.hostName || 'unknown host'}${datePart}`;
}

export function formatVtStatsSummary(stats: VtAnalysisStats): string {
  return `${stats.malicious} Malicious, ${stats.suspicious} Suspicious, ${stats.harmless} Clean`;
}

async function fetchVtJson(params: {
  url: string;
  apiKey: string;
  timeoutMs: number;
  fetchImpl: typeof fetch;
}): Promise<{ status: number; ok: boolean; json: unknown }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), params.timeoutMs);

  let res: Response;
  try {
    res = await params.fetchImpl(params.url, {
      method: 'GET',
      headers: {
        'x-apikey': params.apiKey,
        Accept: 'application/json',
        'User-Agent': 'Trace-OSINT/1.0',
      },
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    if (isAbort) {
      throw new VtReputationError(
        `VirusTotal API request timed out after ${Math.round(params.timeoutMs / 1000)}s.`,
        504,
        'VT_TIMEOUT',
      );
    }
    throw new VtReputationError(
      error instanceof Error
        ? `Failed to reach VirusTotal API: ${error.message}`
        : 'Failed to reach VirusTotal API.',
      502,
      'VT_NETWORK_ERROR',
    );
  } finally {
    clearTimeout(timer);
  }

  const json = (await res.json().catch(() => null)) as unknown;
  return { status: res.status, ok: res.ok, json };
}

export async function runVtReputationLookup(params: {
  target: string;
  type: VtTargetType;
  apiKey: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<VtReputationResult> {
  const {
    target,
    type,
    apiKey,
    timeoutMs = 10_000,
    fetchImpl = fetch,
  } = params;

  const trimmedKey = apiKey.trim();
  if (!trimmedKey) {
    throw new VtReputationError(
      'VIRUSTOTAL_API_KEY is not configured. Add VIRUSTOTAL_API_KEY to your .env file.',
      400,
      'MISSING_VT_API_KEY',
    );
  }

  const { detailUrl, resolutionsUrl } = buildVtTargetUrls(target, type);

  const detailRes = await fetchVtJson({
    url: detailUrl,
    apiKey: trimmedKey,
    timeoutMs,
    fetchImpl,
  });

  if (detailRes.status === 404) {
    throw new VtReputationError(
      `Target "${target}" was not found in VirusTotal.`,
      404,
      'VT_NOT_FOUND',
    );
  }
  if (detailRes.status === 429) {
    throw new VtReputationError(
      'VirusTotal API rate limit exceeded (HTTP 429). Wait briefly and try again.',
      429,
      'VT_RATE_LIMITED',
    );
  }
  if (detailRes.status === 401 || detailRes.status === 403) {
    throw new VtReputationError(
      'VirusTotal API key was rejected (HTTP 401/403). Check VIRUSTOTAL_API_KEY in .env.',
      detailRes.status,
      'VT_UNAUTHORIZED',
    );
  }
  if (!detailRes.ok) {
    throw new VtReputationError(
      `VirusTotal API returned HTTP ${detailRes.status}.`,
      502,
      'VT_UPSTREAM_ERROR',
    );
  }

  const parsedDetail = parseVtTargetResponse(detailRes.json, target, type);

  let resolutions: VtResolutionRecord[] = [];
  const resResponse = await fetchVtJson({
    url: resolutionsUrl,
    apiKey: trimmedKey,
    timeoutMs,
    fetchImpl,
  });

  if (resResponse.ok) {
    resolutions = parseVtResolutionsResponse(
      resResponse.json,
      MAX_VT_RESOLUTIONS,
    );
  } else if (resResponse.status === 429) {
    throw new VtReputationError(
      'VirusTotal API rate limit exceeded while fetching passive DNS resolutions (HTTP 429).',
      429,
      'VT_RATE_LIMITED',
    );
  }
  // 404 or missing passive DNS history leaves resolutions as []

  return {
    ...parsedDetail,
    resolutions,
  };
}

export const VT_HISTORY_ANALYSIS_PROMPT =
  "Based on this VirusTotal passive DNS and reputation data, analyze the target. If the reputation is negative and it has a history of rapidly changing IPs (fast flux), it indicates botnet or malware C2 infrastructure. If it's a domain, look at the historical IPs to see if it has been hosted on bulletproof hosting providers.";

export function buildVtHistoryPrompt(result: VtReputationResult): string {
  const payload = {
    target: result.target,
    type: result.type,
    reputation: result.reputation,
    lastAnalysisStats: result.lastAnalysisStats,
    asOwner: result.asOwner,
    asn: result.asn,
    country: result.country,
    passiveDnsResolutions: result.resolutions.map((r) => ({
      ipAddress: r.ipAddress,
      hostName: r.hostName,
      date: r.formattedDate,
    })),
  };

  return `${VT_HISTORY_ANALYSIS_PROMPT}\n\nVirusTotal Passive DNS & Reputation Data (JSON):\n\`\`\`json\n${JSON.stringify(payload, null, 2)}\n\`\`\``;
}

export async function runBackendVtReputation(params: {
  target: string;
  type: VtTargetType;
  fetchImpl?: typeof fetch;
}): Promise<VtReputationResult> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);
  const { virusTotalKey } = readGlobalSettings();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  if (virusTotalKey) {
    headers['x-vt-key'] = virusTotalKey;
  }

  let res: Response;
  try {
    res = await fetchFn('/api/osint/vt-reputation', {
      method: 'POST',
      headers,
      body: JSON.stringify({ target: params.target, type: params.type }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new Error(
      isAbort
        ? 'VirusTotal lookup timed out after 15s.'
        : error instanceof Error
          ? `Network error contacting VirusTotal endpoint: ${error.message}`
          : 'Network error contacting VirusTotal endpoint.',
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
        : `VirusTotal lookup failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  return json as VtReputationResult;
}
