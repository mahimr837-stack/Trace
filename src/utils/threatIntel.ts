export type ThreatIndicatorType = 'ip' | 'domain';

export interface ThreatPulseSummary {
  name: string;
  tags: string[];
  malware_families: string[];
}

export interface ThreatIntelResult {
  indicator: string;
  type: ThreatIndicatorType;
  pulseCount: number;
  pulses: ThreatPulseSummary[];
}

export const OTX_API_BASE = 'https://otx.alienvault.com/api/v1/indicators';
export const THREAT_INTEL_ENDPOINT = '/api/osint/threat-intel';
export const THREAT_INTEL_USER_AGENT = 'Traceboard-OSINT/1.0';
export const MAX_THREAT_PULSES = 5;

export const THREAT_CONTEXT_ANALYSIS_PROMPT =
  'Based on this AlienVault OTX threat intelligence data, assess the danger of this indicator. Is it actively participating in a botnet, C2 infrastructure, or phishing campaign? What specific malware families is it associated with? If the pulse count is 0, state that it appears clean based on current community reports.';

export class ThreatIntelError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'ThreatIntelError';
    this.status = status;
    this.code = code;
  }
}

const IPV4_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

const DOMAIN_RE =
  /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export function isValidIpv4Indicator(value: string): boolean {
  return IPV4_RE.test(value.trim());
}

export function sanitizeThreatIndicator(
  rawIndicator: unknown,
  rawType: unknown,
):
  | { valid: true; indicator: string; type: ThreatIndicatorType }
  | { valid: false; error: string } {
  if (rawType !== 'ip' && rawType !== 'domain') {
    return {
      valid: false,
      error: "Invalid indicator type. Expected 'ip' or 'domain'.",
    };
  }

  let cleaned =
    typeof rawIndicator === 'string' ? rawIndicator.trim().toLowerCase() : '';

  if (!cleaned) {
    return {
      valid: false,
      error:
        rawType === 'ip'
          ? 'Enter an IPv4 address to check (e.g., 8.8.8.8).'
          : 'Enter a domain name to check (e.g., example.com).',
    };
  }

  if (rawType === 'ip') {
    if (!IPV4_RE.test(cleaned)) {
      return {
        valid: false,
        error: 'Enter a valid IPv4 address (e.g., 1.1.1.1).',
      };
    }
    return { valid: true, indicator: cleaned, type: 'ip' };
  }

  cleaned = cleaned.replace(/^https?:\/\//, '');
  cleaned = cleaned.split(/[/?#]/)[0] ?? '';
  cleaned = cleaned.replace(/:\d+$/, '');
  cleaned = cleaned.replace(/^\.+|\.+$/g, '');

  if (!DOMAIN_RE.test(cleaned)) {
    return {
      valid: false,
      error: 'Enter a valid domain name (e.g., example.com).',
    };
  }

  return { valid: true, indicator: cleaned, type: 'domain' };
}

export function buildOtxIndicatorUrl(
  indicator: string,
  type: ThreatIndicatorType,
): string {
  const section = type === 'ip' ? 'IPv4' : 'domain';
  return `${OTX_API_BASE}/${section}/${encodeURIComponent(indicator.trim())}/general`;
}

function dedupeStrings(items: string[], maxCount: number): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of items) {
    const cleaned = raw.trim();
    if (!cleaned) continue;
    const key = cleaned.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(cleaned);
    if (out.length >= maxCount) break;
  }
  return out;
}

function extractMalwareFamilies(rawFamilies: unknown): string[] {
  if (!Array.isArray(rawFamilies)) return [];
  const extracted: string[] = [];
  for (const entry of rawFamilies) {
    if (typeof entry === 'string') {
      extracted.push(entry);
    } else if (entry && typeof entry === 'object') {
      const obj = entry as { display_name?: unknown; name?: unknown; id?: unknown };
      if (typeof obj.display_name === 'string' && obj.display_name.trim()) {
        extracted.push(obj.display_name);
      } else if (typeof obj.name === 'string' && obj.name.trim()) {
        extracted.push(obj.name);
      } else if (typeof obj.id === 'string' && obj.id.trim()) {
        extracted.push(obj.id);
      }
    }
  }
  return dedupeStrings(extracted, 10);
}

function extractTags(rawTags: unknown): string[] {
  if (!Array.isArray(rawTags)) return [];
  const strings = rawTags.filter((t): t is string => typeof t === 'string');
  return dedupeStrings(strings, 10);
}

/**
 * Parses an AlienVault OTX `/general` indicator JSON payload into a normalized
 * `{ indicator, type, pulseCount, pulses }` structure.
 */
export function parseOtxGeneralResponse(
  json: unknown,
  fallbackIndicator: string,
  type: ThreatIndicatorType,
  maxPulses = MAX_THREAT_PULSES,
): ThreatIntelResult {
  const payload =
    json && typeof json === 'object' ? (json as Record<string, unknown>) : {};

  const indicator =
    typeof payload.indicator === 'string' && payload.indicator.trim()
      ? payload.indicator.trim().toLowerCase()
      : fallbackIndicator.trim().toLowerCase();

  const pulseInfo =
    payload.pulse_info && typeof payload.pulse_info === 'object'
      ? (payload.pulse_info as Record<string, unknown>)
      : {};

  const rawPulses = Array.isArray(pulseInfo.pulses) ? pulseInfo.pulses : [];
  const pulses: ThreatPulseSummary[] = [];

  for (const rawPulse of rawPulses) {
    if (pulses.length >= maxPulses) break;
    if (!rawPulse || typeof rawPulse !== 'object') continue;
    const p = rawPulse as Record<string, unknown>;
    const name =
      typeof p.name === 'string' && p.name.trim()
        ? p.name.trim()
        : 'Unnamed Threat Report';
    const tags = extractTags(p.tags);
    const malware_families = extractMalwareFamilies(p.malware_families);
    pulses.push({ name, tags, malware_families });
  }

  const rawCount = pulseInfo.count;
  const pulseCount =
    typeof rawCount === 'number' && Number.isFinite(rawCount) && rawCount >= 0
      ? Math.floor(rawCount)
      : pulses.length;

  return {
    indicator,
    type,
    pulseCount,
    pulses,
  };
}

/**
 * Queries the public AlienVault OTX API for an IPv4 or Domain indicator.
 */
export async function runOtxThreatIntel(params: {
  indicator: string;
  type: ThreatIndicatorType;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<ThreatIntelResult> {
  const sanitized = sanitizeThreatIndicator(params.indicator, params.type);
  if (!sanitized.valid) {
    throw new ThreatIntelError(sanitized.error, 400, 'INVALID_INDICATOR');
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const timeoutMs = params.timeoutMs ?? 10_000;
  const url = buildOtxIndicatorUrl(sanitized.indicator, sanitized.type);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetchFn(url, {
      method: 'GET',
      headers: {
        'User-Agent': THREAT_INTEL_USER_AGENT,
        Accept: 'application/json',
      },
      signal: controller.signal,
    });

    if (response.status === 404) {
      return {
        indicator: sanitized.indicator,
        type: sanitized.type,
        pulseCount: 0,
        pulses: [],
      };
    }

    if (response.status === 429) {
      throw new ThreatIntelError(
        'AlienVault OTX rate limit reached. Try again shortly.',
        429,
        'UPSTREAM_RATE_LIMITED',
      );
    }

    if (!response.ok) {
      throw new ThreatIntelError(
        `AlienVault OTX returned HTTP ${response.status} for "${sanitized.indicator}".`,
        response.status >= 500 ? 502 : response.status,
        'UPSTREAM_ERROR',
      );
    }

    const json = (await response.json().catch(() => null)) as unknown;
    if (!json || typeof json !== 'object') {
      throw new ThreatIntelError(
        'AlienVault OTX returned an invalid JSON payload.',
        502,
        'INVALID_UPSTREAM_RESPONSE',
      );
    }

    return parseOtxGeneralResponse(json, sanitized.indicator, sanitized.type);
  } catch (error) {
    if (error instanceof ThreatIntelError) {
      throw error;
    }
    if (error instanceof Error && error.name === 'AbortError') {
      throw new ThreatIntelError(
        `AlienVault OTX lookup timed out after ${timeoutMs}ms.`,
        504,
        'UPSTREAM_TIMEOUT',
      );
    }
    throw new ThreatIntelError(
      error instanceof Error
        ? error.message
        : 'AlienVault OTX threat lookup failed.',
      502,
      'UPSTREAM_FETCH_FAILED',
    );
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Builds the LLM threat-context synthesis prompt from OTX pulse intelligence.
 */
export function buildThreatContextPrompt(result: ThreatIntelResult): string {
  const lines = [
    THREAT_CONTEXT_ANALYSIS_PROMPT,
    '',
    'AlienVault OTX Threat Intelligence Summary:',
    `- Indicator: ${result.indicator} (${result.type.toUpperCase()})`,
    `- Status: ${result.pulseCount > 0 ? 'MALICIOUS / FLAGGED' : 'CLEAN'}`,
    `- Total Threat Reports (Pulses): ${result.pulseCount}`,
  ];

  if (result.pulses.length > 0) {
    lines.push('- Top Threat Reports:');
    for (const [idx, pulse] of result.pulses.entries()) {
      const families =
        pulse.malware_families.length > 0
          ? ` | Malware Families: ${pulse.malware_families.join(', ')}`
          : '';
      const tags =
        pulse.tags.length > 0 ? ` | Tags: ${pulse.tags.join(', ')}` : '';
      lines.push(`  ${idx + 1}. ${pulse.name}${families}${tags}`);
    }
  } else {
    lines.push('- Top Threat Reports: None');
  }

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/threat-intel`.
 */
export async function runBackendThreatIntel(params: {
  indicator: string;
  type: ThreatIndicatorType;
  fetchImpl?: typeof fetch;
}): Promise<ThreatIntelResult> {
  const sanitized = sanitizeThreatIndicator(params.indicator, params.type);
  if (!sanitized.valid) {
    throw new Error(sanitized.error);
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const response = await fetchFn(THREAT_INTEL_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      indicator: sanitized.indicator,
      type: sanitized.type,
    }),
  });

  const payload = (await response.json().catch(() => null)) as
    | ThreatIntelResult
    | { error?: string }
    | null;

  if (!response.ok) {
    const message =
      payload && 'error' in payload && typeof payload.error === 'string'
        ? payload.error
        : `Threat intelligence lookup failed (HTTP ${response.status}).`;
    throw new Error(message);
  }

  if (
    !payload ||
    typeof payload !== 'object' ||
    !('pulseCount' in payload) ||
    !Array.isArray(payload.pulses)
  ) {
    throw new Error('Server returned an invalid threat intelligence response.');
  }

  return {
    indicator:
      typeof payload.indicator === 'string'
        ? payload.indicator
        : sanitized.indicator,
    type:
      payload.type === 'ip' || payload.type === 'domain'
        ? payload.type
        : sanitized.type,
    pulseCount: payload.pulseCount,
    pulses: payload.pulses,
  };
}
