import { isPrivateOrReservedIp, type DnsLookupAllFn } from './webRecon';

export interface UrlTraceHop {
  url: string;
  statusCode: number;
  location?: string | null;
}

export interface UrlTraceResult {
  originalUrl: string;
  hops: UrlTraceHop[];
  finalUrl: string;
  trackingParams: Record<string, string>;
  truncated?: boolean;
  errorNote?: string | null;
}

export const URL_TRACE_ENDPOINT = '/api/osint/url-trace';
export const URL_TRACE_MAX_HOPS = 10;
export const URL_TRACE_USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';

export const URL_TRACE_OPSEC_PROMPT =
  'Based on this URL redirect chain and tracking parameters, what can we infer? Is this a marketing tracking link (e.g., Google, Facebook), a known URL shortener, or a malicious redirect? Do the intermediate hops indicate a proxy or cloaking service?';

export const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);

const KNOWN_TRACKING_PARAMS = new Set([
  'utm_source',
  'utm_medium',
  'utm_campaign',
  'utm_term',
  'utm_content',
  'utm_id',
  'fbclid',
  'gclid',
  'gbraid',
  'wbraid',
  'msclkid',
  'ttclid',
  'twclid',
  'yclid',
  'mc_cid',
  'mc_eid',
  'igshid',
  'si',
  'ref',
  'ref_src',
  'ref_url',
  '_hsenc',
  '_hsmi',
  'mkt_tok',
]);

export class UrlTraceError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'UrlTraceError';
    this.status = status;
    this.code = code;
  }
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  '0.0.0.0',
  '::1',
  'metadata.google.internal',
  'instance-data',
]);

/**
 * Validates that a URL explicitly starts with http:// or https:// and does not
 * point to a private, loopback, link-local, or reserved host/IP (SSRF protection).
 */
export function sanitizeTraceUrl(
  rawUrl: unknown,
): { valid: true; url: string; hostname: string } | { valid: false; error: string } {
  const trimmed = typeof rawUrl === 'string' ? rawUrl.trim() : '';
  if (!trimmed) {
    return {
      valid: false,
      error: 'Enter a URL starting with http:// or https:// to trace.',
    };
  }

  if (!/^https?:\/\//i.test(trimmed)) {
    return {
      valid: false,
      error: 'URL must start with http:// or https://.',
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      valid: false,
      error: 'Invalid URL format.',
    };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      valid: false,
      error: 'Only http:// and https:// URLs are supported.',
    };
  }

  if (parsed.username || parsed.password) {
    return {
      valid: false,
      error: 'URLs with embedded credentials are not allowed.',
    };
  }

  const hostname = parsed.hostname
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.+$/, '');

  if (
    !hostname ||
    BLOCKED_HOSTNAMES.has(hostname) ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.home.arpa') ||
    isPrivateOrReservedIp(hostname)
  ) {
    return {
      valid: false,
      error: 'Private, loopback, and reserved hosts/IPs are blocked.',
    };
  }

  if (!hostname.includes('.')) {
    return {
      valid: false,
      error: 'Hostname must be a public domain or public IP address.',
    };
  }

  return {
    valid: true,
    url: parsed.toString(),
    hostname,
  };
}

/**
 * Resolves a redirect `Location` header (relative, protocol-relative, or absolute)
 * against the current hop URL and validates it against SSRF rules.
 */
export function resolveRedirectLocation(
  currentUrl: string,
  locationHeader: string,
): { valid: true; url: string; hostname: string } | { valid: false; error: string } {
  const rawLocation = locationHeader.trim();
  if (!rawLocation) {
    return { valid: false, error: 'Empty redirect Location header.' };
  }

  let resolved: string;
  try {
    resolved = new URL(rawLocation, currentUrl).toString();
  } catch {
    return { valid: false, error: `Malformed redirect Location: ${rawLocation}` };
  }

  return sanitizeTraceUrl(resolved);
}

/**
 * Extracts known tracking & campaign query parameters (`utm_*`, `fbclid`, `gclid`, etc.)
 * from a URL.
 */
export function extractTrackingParams(rawUrl: string): Record<string, string> {
  const params: Record<string, string> = {};
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return params;
  }

  for (const [key, value] of parsed.searchParams.entries()) {
    const lowerKey = key.trim().toLowerCase();
    if (!lowerKey) continue;
    if (
      KNOWN_TRACKING_PARAMS.has(lowerKey) ||
      lowerKey.startsWith('utm_')
    ) {
      params[key] = value;
    }
  }

  return params;
}

async function assertPublicDnsResolution(
  hostname: string,
  dnsLookup?: DnsLookupAllFn,
): Promise<void> {
  if (!dnsLookup) return;
  // Skip DNS lookup if hostname is already an IP literal (already checked by sanitizeTraceUrl)
  if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname) || hostname.includes(':')) {
    return;
  }

  let records: Array<{ address: string; family?: number }>;
  try {
    records = await dnsLookup(hostname);
  } catch {
    throw new UrlTraceError(
      `DNS resolution failed for host "${hostname}".`,
      502,
      'DNS_RESOLUTION_FAILED',
    );
  }

  if (!Array.isArray(records) || records.length === 0) {
    throw new UrlTraceError(
      `No DNS records found for host "${hostname}".`,
      502,
      'DNS_RESOLUTION_FAILED',
    );
  }

  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new UrlTraceError(
        `Blocked SSRF target: "${hostname}" resolves to private or reserved IP ${rec.address}.`,
        400,
        'SSRF_BLOCKED',
      );
    }
  }
}

/**
 * Traces HTTP redirects hop-by-hop (up to `maxHops`, default 10) with manual
 * redirect handling, SSRF checks on every hop, and tracking parameter extraction.
 */
export async function traceUrlRedirects(params: {
  url: string;
  maxHops?: number;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  dnsLookup?: DnsLookupAllFn;
}): Promise<UrlTraceResult> {
  const initial = sanitizeTraceUrl(params.url);
  if (!initial.valid) {
    throw new UrlTraceError(initial.error, 400, 'INVALID_URL');
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const maxHops = Math.max(1, Math.min(params.maxHops ?? URL_TRACE_MAX_HOPS, 15));
  const timeoutMs = params.timeoutMs ?? 8_000;

  const originalUrl = initial.url;
  const hops: UrlTraceHop[] = [];
  const visited = new Set<string>();

  let currentUrl = initial.url;
  let currentHostname = initial.hostname;
  let finalUrl = initial.url;
  let truncated = false;
  let errorNote: string | null = null;

  for (let hopIndex = 0; hopIndex < maxHops; hopIndex++) {
    visited.add(currentUrl);

    try {
      await assertPublicDnsResolution(currentHostname, params.dnsLookup);
    } catch (dnsErr) {
      if (hops.length === 0) {
        throw dnsErr;
      }
      finalUrl = currentUrl;
      errorNote =
        dnsErr instanceof Error ? dnsErr.message : 'DNS resolution failed on redirect hop.';
      break;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    let response: Response;
    try {
      response = await fetchFn(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        headers: {
          'User-Agent': URL_TRACE_USER_AGENT,
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        },
        signal: controller.signal,
      });
    } catch (err) {
      clearTimeout(timer);
      const isAbort = err instanceof Error && err.name === 'AbortError';
      if (hops.length === 0) {
        if (isAbort) {
          throw new UrlTraceError(
            `URL trace timed out after ${timeoutMs}ms.`,
            504,
            'UPSTREAM_TIMEOUT',
          );
        }
        throw new UrlTraceError(
          err instanceof Error
            ? `Unable to reach URL: ${err.message}`
            : 'Unable to reach target URL.',
          502,
          'DEAD_LINK',
        );
      }

      finalUrl = currentUrl;
      errorNote = isAbort
        ? `Hop ${hopIndex + 1} timed out after ${timeoutMs}ms.`
        : `Hop ${hopIndex + 1} unreachable (${err instanceof Error ? err.message : 'network error'}).`;
      break;
    } finally {
      clearTimeout(timer);
    }

    // Release response body immediately so large pages aren't buffered in memory
    if (response.body) {
      void response.body.cancel().catch(() => {});
    }

    const statusCode = response.status;
    const rawLocation = response.headers.get('location');
    const isRedirect =
      REDIRECT_STATUS_CODES.has(statusCode) &&
      typeof rawLocation === 'string' &&
      rawLocation.trim().length > 0;

    hops.push({
      url: currentUrl,
      statusCode,
      location: isRedirect ? rawLocation!.trim() : null,
    });

    if (!isRedirect) {
      finalUrl = currentUrl;
      break;
    }

    const next = resolveRedirectLocation(currentUrl, rawLocation!);
    if (!next.valid) {
      if (hops.length === 1 && /private|loopback|reserved|credentials|http/i.test(next.error)) {
        throw new UrlTraceError(
          `Blocked unsafe redirect target: ${next.error}`,
          400,
          'UNSAFE_REDIRECT',
        );
      }
      finalUrl = currentUrl;
      errorNote = `Stopped at unsafe/invalid redirect: ${next.error}`;
      break;
    }

    if (visited.has(next.url)) {
      finalUrl = next.url;
      errorNote = 'Redirect loop detected.';
      break;
    }

    currentUrl = next.url;
    currentHostname = next.hostname;
    finalUrl = next.url;

    if (hopIndex === maxHops - 1) {
      truncated = true;
      errorNote = `Stopped after maximum ${maxHops} redirect hops.`;
    }
  }

  const trackingParams = extractTrackingParams(finalUrl);

  return {
    originalUrl,
    hops,
    finalUrl,
    trackingParams,
    ...(truncated ? { truncated: true } : {}),
    ...(errorNote ? { errorNote } : {}),
  };
}

/**
 * Builds the LLM link OPSEC & redirect-chain synthesis prompt.
 */
export function buildUrlTraceContextPrompt(result: UrlTraceResult): string {
  const hopLines =
    result.hops.length > 0
      ? result.hops.map(
          (hop, idx) =>
            `  ${idx + 1}. [HTTP ${hop.statusCode}] ${hop.url}${hop.location ? ` -> ${hop.location}` : ''}`,
        )
      : ['  None recorded'];

  const trackingEntries = Object.entries(result.trackingParams);
  const trackingLines =
    trackingEntries.length > 0
      ? trackingEntries.map(([k, v]) => `  - ${k}: ${v}`)
      : ['  None detected'];

  const lines = [
    URL_TRACE_OPSEC_PROMPT,
    '',
    'URL Redirect Trace Summary:',
    `- Original URL: ${result.originalUrl}`,
    `- Total Hops: ${result.hops.length}`,
    '- Redirect Chain:',
    ...hopLines,
    `- Final Destination: ${result.finalUrl}`,
    '- Extracted Tracking Parameters:',
    ...trackingLines,
  ];

  if (result.errorNote) {
    lines.push(`- Trace Note: ${result.errorNote}`);
  }

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/url-trace`.
 */
export async function runBackendUrlTrace(params: {
  url: string;
  fetchImpl?: typeof fetch;
}): Promise<UrlTraceResult> {
  const sanitized = sanitizeTraceUrl(params.url);
  if (!sanitized.valid) {
    throw new Error(sanitized.error);
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const response = await fetchFn(URL_TRACE_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: sanitized.url }),
  });

  const payload = (await response.json().catch(() => null)) as
    | UrlTraceResult
    | { error?: string }
    | null;

  if (!response.ok) {
    const message =
      payload && 'error' in payload && typeof payload.error === 'string'
        ? payload.error
        : `URL redirect trace failed (HTTP ${response.status}).`;
    throw new Error(message);
  }

  if (
    !payload ||
    typeof payload !== 'object' ||
    !Array.isArray((payload as UrlTraceResult).hops) ||
    typeof (payload as UrlTraceResult).finalUrl !== 'string'
  ) {
    throw new Error('Server returned an invalid URL trace response.');
  }

  return payload as UrlTraceResult;
}
