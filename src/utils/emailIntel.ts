export const EMAIL_INTEL_ENDPOINT = '/api/osint/email-intel';
export const MAX_RAW_HEADERS_BYTES = 100 * 1024; // 100 KB

export const DISPOSABLE_EMAIL_DOMAINS = new Set<string>([
  'mailinator.com',
  'tempmail.com',
  'temp-mail.org',
  'temp-mail.io',
  'guerrillamail.com',
  'guerrillamail.org',
  'guerrillamail.net',
  'guerrillamail.biz',
  'sharklasers.com',
  'grr.la',
  'yopmail.com',
  'yopmail.fr',
  '10minutemail.com',
  '10minutemail.net',
  'throwawaymail.com',
  'trashmail.com',
  'trashmail.net',
  'maildrop.cc',
  'dispostable.com',
  'fakeinbox.com',
  'getnada.com',
  'nada.email',
  'mohmal.com',
  'mintemail.com',
  'mailnesia.com',
  'mytemp.email',
  'burnermail.io',
  'mailcatch.com',
  'spamgourmet.com',
  'tempail.com',
  'emailondeck.com',
  'moakt.com',
  'harakirimail.com',
  'discard.email',
  'getairmail.com',
  'anonbox.net',
  'mailinator.net',
  'mailinator.org',
]);

export type EmailIntelMode = 'email' | 'headers';

export interface EmailMxRecord {
  exchange: string;
  priority: number;
}

export interface EmailSpfInfo {
  present: boolean;
  record: string | null;
  policy: 'hardfail' | 'softfail' | 'neutral' | 'pass' | 'unknown';
}

export interface EmailDmarcInfo {
  present: boolean;
  record: string | null;
  policy: string | null;
}

export interface EmailDomainIntel {
  domain: string;
  isDisposable: boolean;
  mx: EmailMxRecord[];
  spf: EmailSpfInfo;
  dmarc: EmailDmarcInfo;
  warnings?: string[];
}

export interface EmailHeaderHop {
  hopNumber: number;
  ip: string | null;
  ips: string[];
  fromHost: string | null;
  byHost: string | null;
  timestamp: string | null;
  timestampIso: string | null;
  raw: string;
}

export interface EmailHeadersIntel {
  from: string | null;
  to: string | null;
  returnPath: string | null;
  xOriginatingIp: string | null;
  subject: string | null;
  date: string | null;
  messageId: string | null;
  authenticationResults: string | null;
  hops: EmailHeaderHop[];
}

export interface EmailIntelResult {
  mode: 'email' | 'headers' | 'both';
  email: string | null;
  domainIntel: EmailDomainIntel | null;
  headersIntel: EmailHeadersIntel | null;
}

export class EmailIntelError extends Error {
  status: number;
  code: string;
  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'EmailIntelError';
    this.status = status;
    this.code = code;
  }
}

const EMAIL_ADDRESS_PATTERN =
  /^[A-Za-z0-9._%+-]+@([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)$/;

export function validateEmailInput(
  rawEmail: unknown,
):
  | { valid: true; email: string; domain: string }
  | { valid: false; error: string } {
  if (typeof rawEmail !== 'string') {
    return { valid: false, error: 'Enter a valid email address.' };
  }
  const cleaned = rawEmail.trim().replace(/^mailto:/i, '');
  if (!cleaned || cleaned.length > 254) {
    return {
      valid: false,
      error: 'Enter a valid email address (e.g., analyst@example.com).',
    };
  }
  const match = cleaned.match(EMAIL_ADDRESS_PATTERN);
  if (!match) {
    return {
      valid: false,
      error: 'Invalid email address format (expected user@domain.tld).',
    };
  }
  const domain = match[1].toLowerCase();
  return { valid: true, email: cleaned.toLowerCase(), domain };
}

export function isDisposableEmailDomain(domain: string): boolean {
  const lower = domain.trim().toLowerCase().replace(/\.$/, '');
  if (!lower) return false;
  if (DISPOSABLE_EMAIL_DOMAINS.has(lower)) return true;
  const parts = lower.split('.');
  if (parts.length > 2) {
    const parent = parts.slice(-2).join('.');
    if (DISPOSABLE_EMAIL_DOMAINS.has(parent)) return true;
  }
  return false;
}

export function parseSpfFromTxtRecords(txtRecords: string[]): EmailSpfInfo {
  const spfRecord =
    txtRecords.find((r) => /^\s*v=spf1(?:\s|$)/i.test(r))?.trim() ?? null;
  if (!spfRecord) {
    return { present: false, record: null, policy: 'unknown' };
  }
  let policy: EmailSpfInfo['policy'] = 'unknown';
  if (/(?:^|\s)-all(?:\s|$)/i.test(spfRecord)) policy = 'hardfail';
  else if (/(?:^|\s)~all(?:\s|$)/i.test(spfRecord)) policy = 'softfail';
  else if (/(?:^|\s)\?all(?:\s|$)/i.test(spfRecord)) policy = 'neutral';
  else if (/(?:^|\s)\+?all(?:\s|$)/i.test(spfRecord)) policy = 'pass';
  return { present: true, record: spfRecord, policy };
}

export function parseDmarcFromTxtRecords(txtRecords: string[]): EmailDmarcInfo {
  const dmarcRecord =
    txtRecords.find((r) => /^\s*v=DMARC1(?:\s*;|\s|$)/i.test(r))?.trim() ??
    null;
  if (!dmarcRecord) {
    return { present: false, record: null, policy: null };
  }
  const policyMatch = dmarcRecord.match(/(?:^|[;\s])p=([a-zA-Z]+)/i);
  const policy = policyMatch ? policyMatch[1].toLowerCase() : null;
  return { present: true, record: dmarcRecord, policy };
}

const IPV4_IN_HEADER_REGEX =
  /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])/g;
const IPV6_IN_HEADER_REGEX =
  /(?<![A-Za-z0-9:])(?:IPv6:)?(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![A-Za-z0-9:])/gi;

function isLikelyIpv6(candidate: string): boolean {
  const clean = candidate.replace(/^IPv6:/i, '').toLowerCase();
  if (!clean || clean === '::' || !clean.includes(':')) return false;
  // Reject HH:MM:SS timestamps (exact 3 decimal 2-digit groups without ::)
  if (/^\d{1,2}:\d{2}:\d{2}$/.test(clean)) return false;
  const doubleColons = clean.split('::').length - 1;
  if (doubleColons > 1) return false;
  const groups = clean.split(':').filter((g) => g.length > 0);
  if (doubleColons === 0 && groups.length !== 8) return false;
  if (doubleColons === 1 && groups.length > 7) return false;
  return groups.every((g) => /^[0-9a-f]{1,4}$/.test(g));
}

function extractIpsFromHeaderValue(value: string): string[] {
  const seen = new Set<string>();
  const ips: string[] = [];

  for (const m of value.matchAll(IPV4_IN_HEADER_REGEX)) {
    const ip = m[0];
    if (!seen.has(ip)) {
      seen.add(ip);
      ips.push(ip);
    }
  }

  for (const m of value.matchAll(IPV6_IN_HEADER_REGEX)) {
    let raw = m[0].replace(/^IPv6:/i, '');
    if (raw.endsWith(':') && !raw.endsWith('::')) raw = raw.slice(0, -1);
    const lower = raw.toLowerCase();
    if (isLikelyIpv6(lower) && !seen.has(lower)) {
      seen.add(lower);
      ips.push(lower);
    }
  }

  return ips;
}

export function unfoldEmailHeaders(
  rawHeaders: string,
): Array<{ name: string; value: string }> {
  const normalized = rawHeaders.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const lines = normalized.split('\n');
  const headers: Array<{ name: string; value: string }> = [];

  for (const line of lines) {
    if (!line.trim()) {
      // If we already collected headers and hit a blank line, stop before body text
      if (headers.length > 0) break;
      continue;
    }

    if (/^[ \t]+/.test(line) && headers.length > 0) {
      headers[headers.length - 1].value =
        `${headers[headers.length - 1].value} ${line.trim()}`.trim();
      continue;
    }

    const colonIdx = line.indexOf(':');
    if (colonIdx > 0) {
      const name = line.slice(0, colonIdx).trim();
      const value = line.slice(colonIdx + 1).trim();
      if (/^[A-Za-z0-9-]+$/.test(name)) {
        headers.push({ name, value });
      }
    }
  }

  return headers;
}

function extractEmailFromHeaderString(value: string | null): string | null {
  if (!value) return null;
  const angleMatch = value.match(/<([^<>\s]+@[^<>\s]+)>/);
  const candidate = angleMatch
    ? angleMatch[1]
    : value.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}/)?.[0];
  if (!candidate) return null;
  const check = validateEmailInput(candidate);
  return check.valid ? check.email : null;
}

export function extractSenderEmailFromHeaders(
  headersIntel: EmailHeadersIntel,
): string | null {
  return (
    extractEmailFromHeaderString(headersIntel.from) ??
    extractEmailFromHeaderString(headersIntel.returnPath)
  );
}

/**
 * Parses raw RFC 5322 email headers into metadata and chronological Received hops.
 */
export function parseRawEmailHeaders(rawHeaders: string): EmailHeadersIntel {
  const entries = unfoldEmailHeaders(rawHeaders);

  let from: string | null = null;
  let to: string | null = null;
  let returnPath: string | null = null;
  let xOriginatingIp: string | null = null;
  let subject: string | null = null;
  let date: string | null = null;
  let messageId: string | null = null;
  let authenticationResults: string | null = null;
  const rawReceived: string[] = [];

  for (const { name, value } of entries) {
    const lower = name.toLowerCase();
    if (lower === 'received' && value) {
      rawReceived.push(value);
    } else if (lower === 'from' && !from) {
      from = value || null;
    } else if (lower === 'to' && !to) {
      to = value || null;
    } else if (lower === 'return-path' && !returnPath) {
      returnPath = value || null;
    } else if (
      (lower === 'x-originating-ip' || lower === 'x-sender-ip') &&
      !xOriginatingIp
    ) {
      const cleanedIp = value.replace(/^\[|\]$/g, '').trim();
      const extracted = extractIpsFromHeaderValue(cleanedIp);
      xOriginatingIp = extracted[0] ?? (cleanedIp || null);
    } else if (lower === 'subject' && !subject) {
      subject = value || null;
    } else if (lower === 'date' && !date) {
      date = value || null;
    } else if (lower === 'message-id' && !messageId) {
      messageId = value || null;
    } else if (lower === 'authentication-results' && !authenticationResults) {
      authenticationResults = value || null;
    }
  }

  // RFC 5322 prepends new Received headers at the top, so reverse for chronological order (origin -> final MX)
  const chronological = [...rawReceived].reverse();
  const hops: EmailHeaderHop[] = chronological.map((raw, idx) => {
    const semiIdx = raw.lastIndexOf(';');
    const routingPart = semiIdx !== -1 ? raw.slice(0, semiIdx).trim() : raw;
    const rawTs = semiIdx !== -1 ? raw.slice(semiIdx + 1).trim() : null;

    let timestampIso: string | null = null;
    if (rawTs) {
      // Strip parenthetical timezone comments like "(PDT)" before Date.parse
      const cleanTs = rawTs.replace(/\s*\([^)]*\)\s*$/, '').trim();
      const parsedMs = Date.parse(cleanTs);
      if (!Number.isNaN(parsedMs)) {
        timestampIso = new Date(parsedMs).toISOString();
      }
    }

    const fromMatch = routingPart.match(/\bfrom\s+([^\s(;,]+)/i);
    const byMatch = routingPart.match(/\bby\s+([^\s(;,]+)/i);
    const ips = extractIpsFromHeaderValue(routingPart);

    return {
      hopNumber: idx + 1,
      ip: ips[0] ?? null,
      ips,
      fromHost: fromMatch ? fromMatch[1] : null,
      byHost: byMatch ? byMatch[1] : null,
      timestamp: rawTs || null,
      timestampIso,
      raw,
    };
  });

  return {
    from,
    to,
    returnPath,
    xOriginatingIp,
    subject,
    date,
    messageId,
    authenticationResults,
    hops,
  };
}

/**
 * Builds the LLM analysis prompt from email domain DNS/SPF/DMARC and/or header routing chain.
 */
export function buildEmailContextPrompt(result: EmailIntelResult): string {
  const lines: string[] = [
    'Based on this email infrastructure and header routing, what can we infer? Is the domain configured securely (SPF/DMARC)? If headers are provided, look for anomalies indicating spoofing, a VPN/proxy relay, or origin server leaks.',
    '',
  ];

  if (result.email) {
    lines.push(`Target Email: ${result.email}`);
  }

  if (result.domainIntel) {
    const d = result.domainIntel;
    lines.push(
      '',
      'Domain Infrastructure:',
      `- Domain: ${d.domain}`,
      `- Disposable Provider: ${d.isDisposable ? 'YES' : 'No'}`,
      `- MX Records (${d.mx.length}): ${
        d.mx.length > 0
          ? d.mx.map((m) => `${m.priority} ${m.exchange}`).join(', ')
          : 'None'
      }`,
      `- SPF: ${d.spf.present ? `Present (${d.spf.policy}) — ${d.spf.record}` : 'MISSING'}`,
      `- DMARC: ${d.dmarc.present ? `Present (p=${d.dmarc.policy ?? 'unknown'}) — ${d.dmarc.record}` : 'MISSING'}`,
    );
  }

  if (result.headersIntel) {
    const h = result.headersIntel;
    lines.push(
      '',
      'Header Metadata:',
      `- From: ${h.from ?? 'N/A'}`,
      `- To: ${h.to ?? 'N/A'}`,
      `- Return-Path: ${h.returnPath ?? 'N/A'}`,
      `- X-Originating-IP: ${h.xOriginatingIp ?? 'N/A'}`,
      `- Authentication-Results: ${h.authenticationResults ?? 'N/A'}`,
      '',
      `Routing Hops (Chronological, ${h.hops.length} total):`,
    );

    if (h.hops.length === 0) {
      lines.push('- No Received hops found');
    } else {
      for (const hop of h.hops) {
        lines.push(
          `- Hop ${hop.hopNumber}: IP=${hop.ip ?? 'none'} | from=${hop.fromHost ?? '?'} -> by=${hop.byHost ?? '?'} | time=${hop.timestampIso ?? hop.timestamp ?? 'unknown'}`,
        );
      }
    }
  }

  lines.push(
    '',
    'Keep the assessment concise, technical, and strictly grounded in the provided DNS and header data.',
  );

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/email-intel`.
 */
export async function runBackendEmailIntel(params: {
  email?: string;
  headers?: string;
  fetchImpl?: typeof fetch;
}): Promise<EmailIntelResult> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20_000);

  const payload: { email?: string; headers?: string } = {};
  if (params.email?.trim()) payload.email = params.email.trim();
  if (params.headers?.trim()) payload.headers = params.headers;

  let res: Response;
  try {
    res = await fetchFn(EMAIL_INTEL_ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new Error(
      isAbort
        ? 'Email intelligence request timed out after 20s.'
        : error instanceof Error
          ? `Network error contacting email intel endpoint: ${error.message}`
          : 'Network error contacting email intel endpoint.',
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
        : `Email intelligence lookup failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  return json as EmailIntelResult;
}
