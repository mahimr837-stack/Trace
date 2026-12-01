export type BreachQueryType = 'email' | 'username';

export type BreachPasswordRisk =
  | 'plaintext'
  | 'easytocrack'
  | 'hardtocrack'
  | 'unknown';

export interface BreachRecord {
  breach_id: string;
  breach_date: string | null;
  data_classes: string[];
  domain: string | null;
  industry: string | null;
  records: number | null;
  password_risk: BreachPasswordRisk;
  verified: boolean;
  description: string | null;
}

export const XPOSEDORNOT_CHECK_EMAIL_URL =
  'https://api.xposedornot.com/v1/check-email';
export const XPOSEDORNOT_ANALYTICS_URL =
  'https://api.xposedornot.com/v1/breach-analytics';

export const USERNAME_BREACH_UNSUPPORTED_MESSAGE =
  'Username breach lookups are not supported by free keyless breach APIs. Enter an email address instead.';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** Error carrying an HTTP status code for the server route to forward. */
export class BreachLookupError extends Error {
  status: number;
  code: string;
  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'BreachLookupError';
    this.status = status;
    this.code = code;
  }
}

export function sanitizeBreachQuery(
  rawQuery: string,
  type: BreachQueryType,
): { valid: boolean; normalized: string; error?: string } {
  const trimmed = rawQuery.trim();
  if (!trimmed) {
    return {
      valid: false,
      normalized: '',
      error: 'Enter an email address or username to check.',
    };
  }

  if (type === 'email') {
    const lower = trimmed.toLowerCase();
    if (!EMAIL_RE.test(lower) || lower.length > 160) {
      return {
        valid: false,
        normalized: '',
        error: 'Enter a valid email address (e.g., target@example.com).',
      };
    }
    return { valid: true, normalized: lower };
  }

  const handle = trimmed.replace(/^@+/, '');
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(handle)) {
    return {
      valid: false,
      normalized: '',
      error:
        'Invalid username (allowed: letters, digits, ".", "_", "-", max 64 chars).',
    };
  }
  return { valid: true, normalized: handle };
}

function isNotFoundPayload(json: unknown): boolean {
  if (!json || typeof json !== 'object') return false;
  const err = (json as { Error?: unknown; error?: unknown }).Error ??
    (json as { error?: unknown }).error;
  return typeof err === 'string' && /not\s*found/i.test(err);
}

/**
 * Parses the XposedOrNot `check-email` payload into a flat list of breach names.
 * Shape: `{ "breaches": [["Adobe", "LinkedIn", ...]] }` or `{ "Error": "Not found" }`.
 */
export function parseXposedCheckEmailResponse(json: unknown): string[] {
  if (!json || typeof json !== 'object' || isNotFoundPayload(json)) return [];
  const raw = (json as { breaches?: unknown }).breaches;
  if (!Array.isArray(raw)) return [];

  const names = new Set<string>();
  const visit = (value: unknown) => {
    if (Array.isArray(value)) {
      value.forEach(visit);
    } else if (typeof value === 'string' && value.trim()) {
      names.add(value.trim());
    }
  };
  visit(raw);
  return Array.from(names);
}

function normalizePasswordRisk(value: unknown): BreachPasswordRisk {
  const v = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (v === 'plaintext' || v === 'easytocrack' || v === 'hardtocrack') return v;
  return 'unknown';
}

function cleanString(value: unknown): string | null {
  return typeof value === 'string' && value.trim() ? value.trim() : null;
}

/**
 * Parses the XposedOrNot `breach-analytics` payload into structured breach records.
 * Uses `ExposedBreaches.breaches_details[]` with `xposed_data` as a `;`-separated list.
 */
export function parseXposedBreachAnalytics(json: unknown): BreachRecord[] {
  if (!json || typeof json !== 'object') return [];
  const exposed = (json as { ExposedBreaches?: unknown }).ExposedBreaches;
  if (!exposed || typeof exposed !== 'object') return [];
  const details = (exposed as { breaches_details?: unknown }).breaches_details;
  if (!Array.isArray(details)) return [];

  const records: BreachRecord[] = [];
  const seen = new Set<string>();

  for (const entry of details) {
    if (!entry || typeof entry !== 'object') continue;
    const e = entry as Record<string, unknown>;
    const breachId = cleanString(e.breach);
    if (!breachId || seen.has(breachId.toLowerCase())) continue;
    seen.add(breachId.toLowerCase());

    const dataClasses =
      typeof e.xposed_data === 'string'
        ? Array.from(
            new Set(
              e.xposed_data
                .split(';')
                .map((c) => c.trim())
                .filter(Boolean),
            ),
          )
        : [];

    const recordsCount =
      typeof e.xposed_records === 'number' && Number.isFinite(e.xposed_records)
        ? e.xposed_records
        : typeof e.xposed_records === 'string' &&
            /^\d+$/.test(e.xposed_records.trim())
          ? Number(e.xposed_records.trim())
          : null;

    records.push({
      breach_id: breachId,
      breach_date:
        cleanString(e.xposed_date) ??
        (typeof e.xposed_date === 'number' ? String(e.xposed_date) : null),
      data_classes: dataClasses,
      domain: cleanString(e.domain),
      industry: cleanString(e.industry),
      records: recordsCount,
      password_risk: normalizePasswordRisk(e.password_risk),
      verified: typeof e.verified === 'string'
        ? e.verified.trim().toLowerCase() === 'yes'
        : e.verified === true,
      description: cleanString(e.details),
    });
  }

  return records;
}

function breachDateSortKey(date: string | null): number {
  if (!date) return -Infinity;
  const yearMatch = date.match(/\d{4}/);
  return yearMatch ? Number(yearMatch[0]) : -Infinity;
}

/**
 * Merges breach names from `check-email` with enriched analytics details.
 * Names with no analytics match are kept with empty data classes. Sorted newest first.
 */
export function mergeBreachResults(
  breachNames: string[],
  detailed: BreachRecord[],
): BreachRecord[] {
  const detailByName = new Map(
    detailed.map((d) => [d.breach_id.toLowerCase(), d]),
  );
  const merged: BreachRecord[] = [];
  const included = new Set<string>();

  for (const name of breachNames) {
    const key = name.toLowerCase();
    if (included.has(key)) continue;
    included.add(key);
    merged.push(
      detailByName.get(key) ?? {
        breach_id: name,
        breach_date: null,
        data_classes: [],
        domain: null,
        industry: null,
        records: null,
        password_risk: 'unknown',
        verified: false,
        description: null,
      },
    );
  }

  // Include analytics-only breaches (if any) that check-email omitted.
  for (const record of detailed) {
    const key = record.breach_id.toLowerCase();
    if (!included.has(key)) {
      included.add(key);
      merged.push(record);
    }
  }

  return merged.sort((a, b) => {
    const diff = breachDateSortKey(b.breach_date) - breachDateSortKey(a.breach_date);
    return diff !== 0 ? diff : a.breach_id.localeCompare(b.breach_id);
  });
}

async function fetchJsonWithTimeout(
  url: string,
  timeoutMs: number,
  fetchImpl: typeof fetch,
  label: string,
): Promise<{ status: number; json: unknown }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        'User-Agent': 'TraceOSINT/1.0 (+https://github.com/mahimr837-stack/Trace)',
      },
      signal: controller.signal,
    });
    const text = await res.text().catch(() => '');
    let json: unknown = null;
    if (text.trim()) {
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
    }
    return { status: res.status, json };
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new BreachLookupError(
      isAbort
        ? `${label} timed out after ${Math.round(timeoutMs / 1000)}s.`
        : `${label} network request failed.`,
      504,
      isAbort ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_NETWORK_ERROR',
    );
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Checks an email against XposedOrNot (`check-email`) and enriches with dates and
 * exposed data classes from `breach-analytics`. Returns `[]` when no breaches exist.
 */
export async function checkEmailBreaches(params: {
  email: string;
  fetchImpl?: typeof fetch;
  checkTimeoutMs?: number;
  analyticsTimeoutMs?: number;
}): Promise<BreachRecord[]> {
  const {
    email,
    fetchImpl = fetch,
    checkTimeoutMs = 10_000,
    analyticsTimeoutMs = 12_000,
  } = params;
  const encoded = encodeURIComponent(email);

  const check = await fetchJsonWithTimeout(
    `${XPOSEDORNOT_CHECK_EMAIL_URL}/${encoded}`,
    checkTimeoutMs,
    fetchImpl,
    'XposedOrNot breach lookup',
  );

  if (check.status === 404 || isNotFoundPayload(check.json)) {
    return [];
  }
  if (check.status === 429) {
    throw new BreachLookupError(
      'XposedOrNot rate limit reached. Wait a few seconds and try again.',
      429,
      'UPSTREAM_RATE_LIMITED',
    );
  }
  if (check.status < 200 || check.status >= 300) {
    throw new BreachLookupError(
      `XposedOrNot returned HTTP ${check.status}.`,
      502,
      'UPSTREAM_ERROR',
    );
  }

  const breachNames = parseXposedCheckEmailResponse(check.json);
  if (breachNames.length === 0) return [];

  // Enrichment is best-effort: fall back to names-only records if it fails.
  let detailed: BreachRecord[] = [];
  try {
    const analytics = await fetchJsonWithTimeout(
      `${XPOSEDORNOT_ANALYTICS_URL}?email=${encoded}`,
      analyticsTimeoutMs,
      fetchImpl,
      'XposedOrNot breach analytics',
    );
    if (analytics.status >= 200 && analytics.status < 300) {
      detailed = parseXposedBreachAnalytics(analytics.json);
    }
  } catch {
    detailed = [];
  }

  return mergeBreachResults(breachNames, detailed);
}

const PASSWORD_RISK_LABELS: Record<BreachPasswordRisk, string> = {
  plaintext: 'plaintext passwords',
  easytocrack: 'weakly hashed passwords',
  hardtocrack: 'strongly hashed passwords',
  unknown: 'password storage unknown',
};

/** Max breaches included in the LLM prompt to keep requests within context limits. */
export const BREACH_PROMPT_LIMIT = 60;

/**
 * Builds the LLM exposure/persona synthesis prompt from breach history.
 */
export function buildBreachExposurePrompt(params: {
  query: string;
  type: BreachQueryType;
  breaches: BreachRecord[];
}): string {
  const included = params.breaches.slice(0, BREACH_PROMPT_LIMIT);
  const lines: string[] = [
    "Based on this breach history, what can we infer about the target's digital footprint? Note the types of services they use (e.g., gaming, fitness, tech forums), their risk profile (e.g., do they reuse passwords?), and any timeline of their online activity.",
    '',
    `Target (${params.type}): ${params.query}`,
    `Breach History (showing ${included.length} of ${params.breaches.length}, newest first):`,
  ];

  for (const b of included) {
    const meta = [
      b.breach_date ? `date ${b.breach_date}` : 'date unknown',
      b.industry ? `industry ${b.industry}` : null,
      b.domain ? `domain ${b.domain}` : null,
      PASSWORD_RISK_LABELS[b.password_risk],
    ]
      .filter(Boolean)
      .join(', ');
    const exposed = b.data_classes.length > 0 ? b.data_classes.join(', ') : 'unknown';
    lines.push(`- ${b.breach_id} (${meta}) — exposed: ${exposed}`);
  }

  lines.push(
    '',
    'Keep the analysis concise and structured. Ground every inference in the listed breaches and avoid overstating certainty.',
  );
  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/breach-check`.
 */
export async function runBackendBreachCheck(params: {
  query: string;
  type: BreachQueryType;
  fetchImpl?: typeof fetch;
}): Promise<BreachRecord[]> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 30_000);

  let res: Response;
  try {
    res = await fetchFn('/api/osint/breach-check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: params.query.trim(), type: params.type }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new Error(
      isAbort
        ? 'Breach check timed out after 30s.'
        : error instanceof Error
          ? `Network error running breach check: ${error.message}`
          : 'Network error running breach check.',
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
        : `Breach check failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  return Array.isArray(json) ? (json as BreachRecord[]) : [];
}
