export interface WhoisLookupResult {
  domain: string;
  registrar: string | null;
  creationDate: string | null;
  expirationDate: string | null;
  lastChangedDate: string | null;
  registrantOrg: string | null;
  isPrivacyProtected: boolean;
  statuses: string[];
  nameservers: string[];
  rdapUrl: string;
}

export const RDAP_DOMAIN_BASE = 'https://rdap.org/domain/';
export const WHOIS_LOOKUP_ENDPOINT = '/api/osint/whois-lookup';
export const WHOIS_USER_AGENT =
  'Mozilla/5.0 (compatible; Traceboard-OSINT/1.0; +https://rdap.org)';

export const WHOIS_RISK_ANALYSIS_PROMPT =
  'Based on this domain registration data, assess the risk. Is the domain newly registered (less than 6 months old) which indicates a potential phishing or burner site? Is it a privacy-protected registration? Does the registrar or expiration date suggest a disposable infrastructure? Note any red flags.';

export class WhoisLookupError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'WhoisLookupError';
    this.status = status;
    this.code = code;
  }
}

const DOMAIN_RE =
  /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export function sanitizeWhoisDomain(
  rawDomain: unknown,
): { valid: true; domain: string } | { valid: false; error: string } {
  let cleaned = typeof rawDomain === 'string' ? rawDomain.trim().toLowerCase() : '';

  if (!cleaned) {
    return {
      valid: false,
      error: 'Enter a domain name to query RDAP (e.g., example.com).',
    };
  }

  cleaned = cleaned.replace(/^https?:\/\//, '');
  cleaned = cleaned.split(/[/?#]/)[0] ?? '';
  cleaned = cleaned.replace(/:\d+$/, '');
  cleaned = cleaned.replace(/^\.+|\.+$/g, '');

  // Strip leading www. when followed by a domain with a TLD
  if (cleaned.startsWith('www.') && cleaned.slice(4).includes('.')) {
    cleaned = cleaned.slice(4);
  }

  if (!DOMAIN_RE.test(cleaned)) {
    return {
      valid: false,
      error: 'Enter a valid domain name (e.g., example.com).',
    };
  }

  return { valid: true, domain: cleaned };
}

export function buildRdapDomainUrl(domain: string): string {
  return `${RDAP_DOMAIN_BASE}${encodeURIComponent(domain.trim().toLowerCase())}`;
}

const PRIVACY_PATTERNS: readonly RegExp[] = [
  /\bredacted\b/i,
  /\bprivacy\b/i,
  /\bwhoisguard\b/i,
  /\bdomains\s+by\s+proxy\b/i,
  /\bwithheld\s+for\s+privacy\b/i,
  /\bcontact\s+privacy\b/i,
  /\bprivate\s+by\s+design\b/i,
  /\bidentity\s+protect\b/i,
  /\bdata\s+protected\b/i,
  /\bnot\s+disclosed\b/i,
  /\bstatutory\s+masking\b/i,
  /\bgdpr\s+masked\b/i,
  /\bproxy\s+protection\b/i,
  /\bregistration\s+private\b/i,
  /\bwhoisprivacy\b/i,
  /\bprivacyprotect\b/i,
  /\bmyprivacy\b/i,
  /\bsuper\s+privacy\b/i,
  /\bperfect\s+privacy\b/i,
];

export function isRedactedOrPrivacyValue(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  return PRIVACY_PATTERNS.some((pattern) => pattern.test(trimmed));
}

function cleanString(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/**
 * Extracts a named property value (such as `fn` or `org`) from an RFC 7095 jCard `vcardArray`.
 */
export function extractVcardField(
  vcardArray: unknown,
  fieldName: string,
): string | null {
  if (!Array.isArray(vcardArray) || vcardArray.length < 2) return null;
  const properties = vcardArray[1];
  if (!Array.isArray(properties)) return null;

  const target = fieldName.toLowerCase();
  for (const prop of properties) {
    if (!Array.isArray(prop) || prop.length < 4) continue;
    const propName = typeof prop[0] === 'string' ? prop[0].toLowerCase() : '';
    if (propName !== target) continue;

    const rawVal = prop[3];
    if (typeof rawVal === 'string') {
      const cleaned = cleanString(rawVal);
      if (cleaned) return cleaned;
    } else if (Array.isArray(rawVal)) {
      const parts = rawVal
        .filter((part): part is string => typeof part === 'string')
        .map((part) => part.trim())
        .filter(Boolean);
      if (parts.length > 0) return parts.join(', ');
    }
  }
  return null;
}

interface RdapEntityLike {
  roles?: unknown;
  handle?: unknown;
  vcardArray?: unknown;
  remarks?: unknown;
  entities?: unknown;
  publicIds?: unknown;
}

function collectEntitiesWithRole(
  entities: unknown,
  roleName: string,
  out: RdapEntityLike[] = [],
): RdapEntityLike[] {
  if (!Array.isArray(entities)) return out;
  const targetRole = roleName.toLowerCase();

  for (const item of entities) {
    if (!item || typeof item !== 'object') continue;
    const entity = item as RdapEntityLike;
    const roles = Array.isArray(entity.roles)
      ? entity.roles
          .filter((r): r is string => typeof r === 'string')
          .map((r) => r.toLowerCase())
      : [];
    if (roles.includes(targetRole)) {
      out.push(entity);
    }
    if (Array.isArray(entity.entities)) {
      collectEntitiesWithRole(entity.entities, roleName, out);
    }
  }
  return out;
}

function entityRemarksMentionRedaction(remarks: unknown): boolean {
  if (!Array.isArray(remarks)) return false;
  for (const remark of remarks) {
    if (!remark || typeof remark !== 'object') continue;
    const r = remark as { title?: unknown; description?: unknown };
    const title = typeof r.title === 'string' ? r.title : '';
    const desc = Array.isArray(r.description)
      ? r.description.filter((d): d is string => typeof d === 'string').join(' ')
      : '';
    if (/\bredact|privacy|withheld|masked\b/i.test(`${title} ${desc}`)) {
      return true;
    }
  }
  return false;
}

/**
 * Parses an RDAP domain JSON payload into a normalized `WhoisLookupResult`.
 */
export function parseRdapDomainResponse(
  json: unknown,
  fallbackDomain: string,
): WhoisLookupResult {
  const payload =
    json && typeof json === 'object' ? (json as Record<string, unknown>) : {};

  const domain =
    cleanString(payload.ldhName)?.toLowerCase() ??
    cleanString(payload.unicodeName)?.toLowerCase() ??
    fallbackDomain.trim().toLowerCase();

  // Extract Registrar
  const registrarEntities = collectEntitiesWithRole(
    payload.entities,
    'registrar',
  );
  let registrar: string | null = null;
  for (const entity of registrarEntities) {
    const fn = extractVcardField(entity.vcardArray, 'fn');
    const org = extractVcardField(entity.vcardArray, 'org');
    if (fn) {
      registrar = fn;
      break;
    }
    if (org) {
      registrar = org;
      break;
    }
    const handle = cleanString(entity.handle);
    if (handle) {
      registrar = handle;
      break;
    }
  }

  // Extract Registrant Organization & Privacy Protection status
  const registrantEntities = collectEntitiesWithRole(
    payload.entities,
    'registrant',
  );
  let registrantOrg: string | null = null;
  let isPrivacyProtected = false;

  if (registrantEntities.length === 0) {
    // Thin registries (e.g. Verisign .com) and GDPR-redacted responses omit registrant details
    isPrivacyProtected = true;
  } else {
    let foundExplicitOrg: string | null = null;
    let sawRedactionSignal = false;

    for (const entity of registrantEntities) {
      const org = extractVcardField(entity.vcardArray, 'org');
      const fn = extractVcardField(entity.vcardArray, 'fn');
      const candidate = org ?? fn;

      if (entityRemarksMentionRedaction(entity.remarks)) {
        sawRedactionSignal = true;
      }

      if (candidate) {
        if (isRedactedOrPrivacyValue(candidate)) {
          sawRedactionSignal = true;
        } else if (!foundExplicitOrg) {
          foundExplicitOrg = candidate;
        }
      }
    }

    if (foundExplicitOrg) {
      registrantOrg = foundExplicitOrg;
      isPrivacyProtected = false;
    } else {
      registrantOrg = null;
      isPrivacyProtected =
        sawRedactionSignal ||
        Array.isArray(payload.redacted) ||
        entityRemarksMentionRedaction(payload.remarks) ||
        entityRemarksMentionRedaction(payload.notices) ||
        true;
    }
  }

  // Extract Events (registration, expiration, last changed)
  let creationDate: string | null = null;
  let expirationDate: string | null = null;
  let lastChangedDate: string | null = null;

  if (Array.isArray(payload.events)) {
    for (const rawEvent of payload.events) {
      if (!rawEvent || typeof rawEvent !== 'object') continue;
      const ev = rawEvent as { eventAction?: unknown; eventDate?: unknown };
      const action = cleanString(ev.eventAction)?.toLowerCase();
      const date = cleanString(ev.eventDate);
      if (!action || !date) continue;

      if (action === 'registration' && !creationDate) {
        creationDate = date;
      } else if (action === 'expiration' && !expirationDate) {
        expirationDate = date;
      } else if (action === 'last changed' && !lastChangedDate) {
        lastChangedDate = date;
      }
    }
  }

  // Extract Domain Statuses
  const statuses = Array.isArray(payload.status)
    ? payload.status
        .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
        .map((s) => s.trim())
    : [];

  // Extract Nameservers
  const nameservers = Array.isArray(payload.nameservers)
    ? payload.nameservers
        .map((ns) => {
          if (!ns || typeof ns !== 'object') return null;
          return cleanString((ns as { ldhName?: unknown }).ldhName)?.toLowerCase() ?? null;
        })
        .filter((ns): ns is string => Boolean(ns))
    : [];

  // Self RDAP URL
  let rdapUrl = buildRdapDomainUrl(domain);
  if (Array.isArray(payload.links)) {
    for (const link of payload.links) {
      if (!link || typeof link !== 'object') continue;
      const l = link as { rel?: unknown; href?: unknown };
      if (l.rel === 'self' && typeof l.href === 'string' && l.href.trim()) {
        rdapUrl = l.href.trim();
        break;
      }
    }
  }

  return {
    domain,
    registrar,
    creationDate,
    expirationDate,
    lastChangedDate,
    registrantOrg,
    isPrivacyProtected,
    statuses,
    nameservers,
    rdapUrl,
  };
}

/**
 * Formats an ISO date string into `YYYY-MM-DD`, or returns `'Unknown'` when absent.
 */
export function formatRdapDate(isoDate: string | null | undefined): string {
  if (!isoDate) return 'Unknown';
  const parsed = new Date(isoDate);
  if (Number.isNaN(parsed.getTime())) return isoDate;
  return parsed.toISOString().slice(0, 10);
}

/**
 * Calculates a human-readable domain age string from an ISO creation date
 * (e.g., `"3 years ago"`, `"1 year, 4 months ago"`, `"5 months ago"`, `"12 days ago"`).
 */
export function formatDomainAge(
  isoDate: string | null | undefined,
  now: Date = new Date(),
): string | null {
  if (!isoDate) return null;
  const created = new Date(isoDate);
  if (Number.isNaN(created.getTime())) return null;

  const diffMs = now.getTime() - created.getTime();
  if (diffMs < 0) return 'Future date';

  const totalDays = Math.floor(diffMs / (1000 * 60 * 60 * 24));
  if (totalDays === 0) return 'Today';
  if (totalDays < 30) {
    return `${totalDays} ${totalDays === 1 ? 'day' : 'days'} ago`;
  }

  let years = now.getUTCFullYear() - created.getUTCFullYear();
  let months = now.getUTCMonth() - created.getUTCMonth();
  if (now.getUTCDate() < created.getUTCDate()) {
    months -= 1;
  }
  if (months < 0) {
    years -= 1;
    months += 12;
  }

  if (years <= 0) {
    const safeMonths = Math.max(1, months);
    return `${safeMonths} ${safeMonths === 1 ? 'month' : 'months'} ago`;
  }

  const yearLabel = `${years} ${years === 1 ? 'year' : 'years'}`;
  if (months === 0) {
    return `${yearLabel} ago`;
  }
  const monthLabel = `${months} ${months === 1 ? 'month' : 'months'}`;
  return `${yearLabel}, ${monthLabel} ago`;
}

/**
 * Returns true if the domain was registered fewer than 6 months (~183 days) ago.
 */
export function isNewlyRegisteredDomain(
  isoDate: string | null | undefined,
  now: Date = new Date(),
): boolean {
  if (!isoDate) return false;
  const created = new Date(isoDate);
  if (Number.isNaN(created.getTime())) return false;
  const diffDays = (now.getTime() - created.getTime()) / (1000 * 60 * 60 * 24);
  return diffDays >= 0 && diffDays < 183;
}

/**
 * Server-side RDAP domain registration lookup via `https://rdap.org/domain/{domain}`.
 */
export async function runRdapDomainLookup(params: {
  domain: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<WhoisLookupResult> {
  const sanitized = sanitizeWhoisDomain(params.domain);
  if (!sanitized.valid) {
    throw new WhoisLookupError(sanitized.error, 400, 'INVALID_DOMAIN');
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const timeoutMs = params.timeoutMs ?? 10_000;
  const url = buildRdapDomainUrl(sanitized.domain);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetchFn(url, {
      method: 'GET',
      headers: {
        'User-Agent': WHOIS_USER_AGENT,
        Accept: 'application/rdap+json, application/json;q=0.9',
      },
      redirect: 'follow',
      signal: controller.signal,
    });

    if (response.status === 404) {
      throw new WhoisLookupError(
        `Domain "${sanitized.domain}" was not found in RDAP (unregistered or unsupported TLD).`,
        404,
        'DOMAIN_NOT_FOUND',
      );
    }

    if (response.status === 429) {
      throw new WhoisLookupError(
        'RDAP registry rate limit reached. Try again shortly.',
        429,
        'UPSTREAM_RATE_LIMITED',
      );
    }

    if (!response.ok) {
      throw new WhoisLookupError(
        `RDAP registry returned HTTP ${response.status} for "${sanitized.domain}".`,
        response.status >= 500 ? 502 : response.status,
        'UPSTREAM_ERROR',
      );
    }

    const json = (await response.json().catch(() => null)) as unknown;
    if (!json || typeof json !== 'object') {
      throw new WhoisLookupError(
        'RDAP registry returned an invalid JSON payload.',
        502,
        'INVALID_UPSTREAM_RESPONSE',
      );
    }

    return parseRdapDomainResponse(json, sanitized.domain);
  } catch (error) {
    if (error instanceof WhoisLookupError) {
      throw error;
    }
    if (error instanceof Error && error.name === 'AbortError') {
      throw new WhoisLookupError(
        `RDAP lookup timed out after ${timeoutMs}ms.`,
        504,
        'UPSTREAM_TIMEOUT',
      );
    }
    throw new WhoisLookupError(
      error instanceof Error ? error.message : 'RDAP domain lookup failed.',
      502,
      'UPSTREAM_FETCH_FAILED',
    );
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Builds the LLM registration risk synthesis prompt from parsed RDAP data.
 */
export function buildWhoisRiskPrompt(
  result: WhoisLookupResult,
  now: Date = new Date(),
): string {
  const age = formatDomainAge(result.creationDate, now) ?? 'Unknown';
  const isNew = isNewlyRegisteredDomain(result.creationDate, now);

  const lines = [
    WHOIS_RISK_ANALYSIS_PROMPT,
    '',
    'Domain Registration Data (RDAP):',
    `- Domain: ${result.domain}`,
    `- Registrar: ${result.registrar ?? 'Unknown'}`,
    `- Created: ${formatRdapDate(result.creationDate)} (${age})`,
    `- Newly Registered (<6 months): ${isNew ? 'Yes' : 'No'}`,
    `- Expires: ${formatRdapDate(result.expirationDate)}`,
    `- Last Changed: ${formatRdapDate(result.lastChangedDate)}`,
    `- Registrant Organization: ${
      result.isPrivacyProtected || !result.registrantOrg
        ? 'REDACTED'
        : result.registrantOrg
    }`,
    `- Privacy Protected: ${result.isPrivacyProtected ? 'Yes' : 'No'}`,
    `- Statuses: ${result.statuses.length > 0 ? result.statuses.join(', ') : 'None listed'}`,
    `- Nameservers: ${result.nameservers.length > 0 ? result.nameservers.join(', ') : 'None listed'}`,
  ];

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/whois-lookup`.
 */
export async function runBackendWhoisLookup(params: {
  domain: string;
  fetchImpl?: typeof fetch;
}): Promise<WhoisLookupResult> {
  const sanitized = sanitizeWhoisDomain(params.domain);
  if (!sanitized.valid) {
    throw new Error(sanitized.error);
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const response = await fetchFn(WHOIS_LOOKUP_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ domain: sanitized.domain }),
  });

  const payload = (await response.json().catch(() => null)) as
    | WhoisLookupResult
    | { error?: string }
    | null;

  if (!response.ok) {
    const message =
      payload && 'error' in payload && typeof payload.error === 'string'
        ? payload.error
        : `WHOIS / RDAP lookup failed (HTTP ${response.status}).`;
    throw new Error(message);
  }

  if (!payload || typeof payload !== 'object' || !('domain' in payload)) {
    throw new Error('Server returned an invalid WHOIS response.');
  }

  return payload as WhoisLookupResult;
}
