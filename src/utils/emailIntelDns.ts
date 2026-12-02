import dns from 'node:dns/promises';
import {
  EmailIntelError,
  extractSenderEmailFromHeaders,
  isDisposableEmailDomain,
  MAX_RAW_HEADERS_BYTES,
  parseDmarcFromTxtRecords,
  parseRawEmailHeaders,
  parseSpfFromTxtRecords,
  validateEmailInput,
  type EmailDomainIntel,
  type EmailIntelResult,
  type EmailMxRecord,
} from './emailIntel';

export interface EmailDnsResolver {
  resolveMx(hostname: string): Promise<Array<{ exchange: string; priority: number }>>;
  resolveTxt(hostname: string): Promise<string[][]>;
}

async function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<T>((_, reject) => {
        timer = setTimeout(() => {
          reject(new Error(`DNS lookup timed out after ${timeoutMs}ms`));
        }, timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function runEmailDomainLookup(params: {
  domain: string;
  dnsImpl?: EmailDnsResolver;
  timeoutMs?: number;
}): Promise<EmailDomainIntel> {
  const { domain, dnsImpl = dns, timeoutMs = 8_000 } = params;
  const cleanDomain = domain.trim().toLowerCase().replace(/\.$/, '');
  const warnings: string[] = [];

  const [mxSettled, txtSettled, dmarcSettled] = await Promise.allSettled([
    withTimeout(dnsImpl.resolveMx(cleanDomain), timeoutMs),
    withTimeout(dnsImpl.resolveTxt(cleanDomain), timeoutMs),
    withTimeout(dnsImpl.resolveTxt(`_dmarc.${cleanDomain}`), timeoutMs),
  ]);

  let mx: EmailMxRecord[] = [];
  if (mxSettled.status === 'fulfilled' && Array.isArray(mxSettled.value)) {
    mx = mxSettled.value
      .map((item) => ({
        exchange: String(item.exchange || '').replace(/\.$/, ''),
        priority:
          typeof item.priority === 'number' && Number.isFinite(item.priority)
            ? item.priority
            : 0,
      }))
      .filter((m) => Boolean(m.exchange))
      .sort((a, b) => a.priority - b.priority);
  } else if (mxSettled.status === 'rejected') {
    const errCode = (mxSettled.reason as { code?: string })?.code;
    if (errCode && errCode !== 'ENODATA' && errCode !== 'ENOTFOUND') {
      warnings.push(`MX lookup warning (${errCode}).`);
    }
  }

  const rootTxt: string[] =
    txtSettled.status === 'fulfilled' && Array.isArray(txtSettled.value)
      ? txtSettled.value.map((chunks) =>
          Array.isArray(chunks) ? chunks.join('') : String(chunks),
        )
      : [];

  const dmarcTxt: string[] =
    dmarcSettled.status === 'fulfilled' && Array.isArray(dmarcSettled.value)
      ? dmarcSettled.value.map((chunks) =>
          Array.isArray(chunks) ? chunks.join('') : String(chunks),
        )
      : [];

  const spf = parseSpfFromTxtRecords(rootTxt);
  const dmarc = parseDmarcFromTxtRecords(dmarcTxt);

  return {
    domain: cleanDomain,
    isDisposable: isDisposableEmailDomain(cleanDomain),
    mx,
    spf,
    dmarc,
    ...(warnings.length > 0 ? { warnings } : {}),
  };
}

export async function runEmailIntel(params: {
  email?: unknown;
  headers?: unknown;
  dnsImpl?: EmailDnsResolver;
  timeoutMs?: number;
}): Promise<EmailIntelResult> {
  const hasEmail = typeof params.email === 'string' && params.email.trim().length > 0;
  const hasHeaders =
    typeof params.headers === 'string' && params.headers.trim().length > 0;

  if (!hasEmail && !hasHeaders) {
    throw new EmailIntelError(
      'Provide either an email address or raw email headers to analyze.',
      400,
      'MISSING_INPUT',
    );
  }

  let emailAddress: string | null = null;
  let targetDomain: string | null = null;
  if (hasEmail) {
    const validated = validateEmailInput(params.email);
    if (!validated.valid) {
      throw new EmailIntelError(validated.error, 400, 'INVALID_EMAIL');
    }
    emailAddress = validated.email;
    targetDomain = validated.domain;
  }

  let headersIntel = null;
  if (hasHeaders) {
    const rawHeaders = String(params.headers);
    const bytes = Buffer.byteLength(rawHeaders, 'utf8');
    if (bytes > MAX_RAW_HEADERS_BYTES) {
      throw new EmailIntelError(
        `Raw headers exceed the 100KB size limit (${Math.ceil(bytes / 1024)}KB provided).`,
        413,
        'HEADERS_TOO_LARGE',
      );
    }

    const parsed = parseRawEmailHeaders(rawHeaders);
    const hasAnyHeaderSignal =
      parsed.hops.length > 0 ||
      Boolean(parsed.from) ||
      Boolean(parsed.to) ||
      Boolean(parsed.returnPath) ||
      Boolean(parsed.xOriginatingIp) ||
      Boolean(parsed.subject) ||
      Boolean(parsed.messageId);

    if (!hasAnyHeaderSignal) {
      throw new EmailIntelError(
        'Could not parse any valid RFC 5322 email headers (expected Received, From, To, Return-Path, or X-Originating-IP).',
        400,
        'INVALID_HEADERS',
      );
    }

    headersIntel = parsed;

    // If no explicit email was passed, opportunistically resolve domain intel from From / Return-Path
    if (!targetDomain) {
      const extractedEmail = extractSenderEmailFromHeaders(parsed);
      if (extractedEmail) {
        const checked = validateEmailInput(extractedEmail);
        if (checked.valid) {
          emailAddress = checked.email;
          targetDomain = checked.domain;
        }
      }
    }
  }

  let domainIntel: EmailDomainIntel | null = null;
  if (targetDomain) {
    domainIntel = await runEmailDomainLookup({
      domain: targetDomain,
      dnsImpl: params.dnsImpl,
      timeoutMs: params.timeoutMs,
    });
  }

  const mode: EmailIntelResult['mode'] =
    hasEmail && hasHeaders ? 'both' : hasHeaders ? 'headers' : 'email';

  return {
    mode,
    email: emailAddress,
    domainIntel,
    headersIntel,
  };
}
