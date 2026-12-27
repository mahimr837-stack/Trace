export interface DomainMxRecord {
  exchange: string;
  priority: number;
}

export interface DomainDnsRecords {
  A: string[];
  AAAA: string[];
  MX: DomainMxRecord[];
  TXT: string[];
  NS: string[];
}

export interface DomainReconResult {
  domain: string;
  dns: DomainDnsRecords;
  subdomains: string[];
  warnings: string[];
}

export interface DnsPromisesLike {
  resolve4: (hostname: string) => Promise<string[]>;
  resolve6: (hostname: string) => Promise<string[]>;
  resolveMx: (
    hostname: string,
  ) => Promise<Array<{ exchange: string; priority: number }>>;
  resolveTxt: (hostname: string) => Promise<string[][]>;
  resolveNs: (hostname: string) => Promise<string[]>;
}

const DOMAIN_RE =
  /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

const HOSTNAME_RE =
  /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

export function sanitizeDomainInput(rawDomain: string): {
  valid: boolean;
  normalized: string;
  error?: string;
} {
  let cleaned = rawDomain.trim().toLowerCase();
  if (!cleaned) {
    return {
      valid: false,
      normalized: '',
      error: 'Enter a domain name to inspect (e.g., example.com).',
    };
  }

  // Strip optional protocol, path, query, hash, and port if user pasted a URL
  cleaned = cleaned.replace(/^https?:\/\//, '');
  cleaned = cleaned.split(/[/?#]/)[0] ?? '';
  cleaned = cleaned.replace(/:\d+$/, '');
  cleaned = cleaned.replace(/^\.+|\.+$/g, '');

  if (!DOMAIN_RE.test(cleaned)) {
    return {
      valid: false,
      normalized: '',
      error: 'Enter a valid domain name (e.g., example.com or sub.example.org).',
    };
  }

  return {
    valid: true,
    normalized: cleaned,
  };
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      const err = new Error(`${label} timed out after ${timeoutMs}ms`);
      (err as Error & { code?: string }).code = 'ETIMEOUT';
      reject(err);
    }, timeoutMs);

    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}

function getDnsErrorCode(error: unknown): string {
  if (error && typeof error === 'object' && 'code' in error) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === 'string') return code;
  }
  return '';
}

export async function resolveDomainDnsRecords(params: {
  domain: string;
  dnsResolver: DnsPromisesLike;
  timeoutMs?: number;
}): Promise<{ dns: DomainDnsRecords; warnings: string[] }> {
  const { domain, dnsResolver, timeoutMs = 6_000 } = params;
  const warnings: string[] = [];

  const [aRes, aaaaRes, mxRes, txtRes, nsRes] = await Promise.allSettled([
    withTimeout(dnsResolver.resolve4(domain), timeoutMs, 'DNS A lookup'),
    withTimeout(dnsResolver.resolve6(domain), timeoutMs, 'DNS AAAA lookup'),
    withTimeout(dnsResolver.resolveMx(domain), timeoutMs, 'DNS MX lookup'),
    withTimeout(dnsResolver.resolveTxt(domain), timeoutMs, 'DNS TXT lookup'),
    withTimeout(dnsResolver.resolveNs(domain), timeoutMs, 'DNS NS lookup'),
  ]);

  const dns: DomainDnsRecords = {
    A: [],
    AAAA: [],
    MX: [],
    TXT: [],
    NS: [],
  };

  let nxdomainCount = 0;
  let timeoutCount = 0;

  const inspectRejection = (reason: unknown) => {
    const code = getDnsErrorCode(reason);
    if (code === 'ENOTFOUND' || code === 'NXDOMAIN') {
      nxdomainCount++;
    } else if (code === 'ETIMEOUT' || code === 'TIMEOUT') {
      timeoutCount++;
    }
  };

  if (aRes.status === 'fulfilled' && Array.isArray(aRes.value)) {
    dns.A = Array.from(new Set(aRes.value.map((ip) => ip.trim()).filter(Boolean))).sort();
  } else if (aRes.status === 'rejected') {
    inspectRejection(aRes.reason);
  }

  if (aaaaRes.status === 'fulfilled' && Array.isArray(aaaaRes.value)) {
    dns.AAAA = Array.from(
      new Set(aaaaRes.value.map((ip) => ip.trim()).filter(Boolean)),
    ).sort();
  } else if (aaaaRes.status === 'rejected') {
    inspectRejection(aaaaRes.reason);
  }

  if (mxRes.status === 'fulfilled' && Array.isArray(mxRes.value)) {
    const seenMx = new Set<string>();
    const normalizedMx: DomainMxRecord[] = [];
    for (const entry of mxRes.value) {
      const exchange = String(entry?.exchange ?? '')
        .trim()
        .toLowerCase()
        .replace(/\.+$/, '');
      const priority = Number.isFinite(entry?.priority) ? entry.priority : 0;
      if (!exchange) continue;
      const key = `${priority}:${exchange}`;
      if (!seenMx.has(key)) {
        seenMx.add(key);
        normalizedMx.push({ exchange, priority });
      }
    }
    normalizedMx.sort((a, b) =>
      a.priority !== b.priority
        ? a.priority - b.priority
        : a.exchange.localeCompare(b.exchange),
    );
    dns.MX = normalizedMx;
  } else if (mxRes.status === 'rejected') {
    inspectRejection(mxRes.reason);
  }

  if (txtRes.status === 'fulfilled' && Array.isArray(txtRes.value)) {
    const txtValues = txtRes.value
      .map((chunks) =>
        Array.isArray(chunks) ? chunks.join('').trim() : String(chunks ?? '').trim(),
      )
      .filter(Boolean);
    dns.TXT = Array.from(new Set(txtValues));
  } else if (txtRes.status === 'rejected') {
    inspectRejection(txtRes.reason);
  }

  if (nsRes.status === 'fulfilled' && Array.isArray(nsRes.value)) {
    dns.NS = Array.from(
      new Set(
        nsRes.value
          .map((ns) => ns.trim().toLowerCase().replace(/\.+$/, ''))
          .filter(Boolean),
      ),
    ).sort();
  } else if (nsRes.status === 'rejected') {
    inspectRejection(nsRes.reason);
  }

  const totalRecords =
    dns.A.length + dns.AAAA.length + dns.MX.length + dns.TXT.length + dns.NS.length;

  if (totalRecords === 0 && nxdomainCount > 0) {
    warnings.push(`DNS lookup returned NXDOMAIN for ${domain}.`);
  }
  if (timeoutCount > 0) {
    warnings.push(
      `${timeoutCount} DNS record ${timeoutCount === 1 ? 'query' : 'queries'} timed out.`,
    );
  }

  return { dns, warnings };
}

/**
 * Extracts unique, normalized subdomains for `rootDomain` from crt.sh JSON rows.
 */
export function parseCrtShSubdomains(
  rawEntries: unknown,
  rootDomain: string,
): string[] {
  if (!Array.isArray(rawEntries)) return [];
  const rootLower = rootDomain.trim().toLowerCase().replace(/\.+$/, '');
  if (!rootLower) return [];

  const suffix = `.${rootLower}`;
  const found = new Set<string>();

  for (const row of rawEntries) {
    if (!row || typeof row !== 'object') continue;
    const rec = row as { name_value?: unknown; common_name?: unknown };
    const candidates: string[] = [];

    if (typeof rec.name_value === 'string') {
      candidates.push(...rec.name_value.split(/[\r\n,]+/));
    }
    if (typeof rec.common_name === 'string') {
      candidates.push(rec.common_name);
    }

    for (const raw of candidates) {
      let host = raw.trim().toLowerCase();
      if (!host) continue;
      // Strip wildcard prefixes such as *.sub.example.com
      host = host.replace(/^\*\./, '');
      host = host.replace(/\.+$/, '');

      if (!host || host === rootLower) continue;
      if (!host.endsWith(suffix)) continue;
      if (!HOSTNAME_RE.test(host)) continue;

      found.add(host);
    }
  }

  return Array.from(found).sort((a, b) => a.localeCompare(b));
}

export async function fetchCrtShSubdomains(params: {
  domain: string;
  timeoutMs?: number;
  retryDelayMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<{ subdomains: string[]; warning?: string }> {
  const {
    domain,
    timeoutMs = 10_000,
    retryDelayMs = 2_000,
    fetchImpl = fetch,
  } = params;
  const url = `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`;

  for (let attempt = 0; attempt < 2; attempt++) {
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

      if (!res.ok) {
        if (attempt === 0 && (res.status === 404 || res.status >= 500)) {
          try {
            await res.body?.cancel();
          } catch {
            // ignore cancel error
          }
          clearTimeout(timer);
          if (retryDelayMs > 0) {
            await new Promise((resolve) => setTimeout(resolve, retryDelayMs));
          }
          continue;
        }
        return {
          subdomains: [],
          warning: `Certificate Transparency lookup (crt.sh) returned HTTP ${res.status}.`,
        };
      }

      const rawText = await res.text();
      if (!rawText.trim()) {
        return { subdomains: [] };
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(rawText);
      } catch {
        return {
          subdomains: [],
          warning: 'Certificate Transparency lookup (crt.sh) returned non-JSON output.',
        };
      }

      return {
        subdomains: parseCrtShSubdomains(parsed, domain),
      };
    } catch (error) {
      const isAbort = error instanceof Error && error.name === 'AbortError';
      return {
        subdomains: [],
        warning: isAbort
          ? `Certificate Transparency lookup (crt.sh) timed out after ${Math.round(timeoutMs / 1000)}s.`
          : 'Certificate Transparency lookup (crt.sh) failed.',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    subdomains: [],
    warning: 'Certificate Transparency lookup (crt.sh) failed.',
  };
}

export async function runDomainRecon(params: {
  domain: string;
  dnsResolver: DnsPromisesLike;
  fetchImpl?: typeof fetch;
  dnsTimeoutMs?: number;
  crtTimeoutMs?: number;
  crtRetryDelayMs?: number;
}): Promise<DomainReconResult> {
  const sanitized = sanitizeDomainInput(params.domain);
  if (!sanitized.valid) {
    throw new Error(sanitized.error || 'Invalid domain name.');
  }

  const [dnsOutcome, crtOutcome] = await Promise.all([
    resolveDomainDnsRecords({
      domain: sanitized.normalized,
      dnsResolver: params.dnsResolver,
      timeoutMs: params.dnsTimeoutMs ?? 6_000,
    }),
    fetchCrtShSubdomains({
      domain: sanitized.normalized,
      timeoutMs: params.crtTimeoutMs ?? 10_000,
      retryDelayMs: params.crtRetryDelayMs,
      fetchImpl: params.fetchImpl ?? fetch,
    }),
  ]);

  const warnings = [...dnsOutcome.warnings];
  if (crtOutcome.warning) {
    warnings.push(crtOutcome.warning);
  }

  return {
    domain: sanitized.normalized,
    dns: dnsOutcome.dns,
    subdomains: crtOutcome.subdomains,
    warnings,
  };
}

/**
 * Builds the LLM infrastructure synthesis prompt from DNS records and top 20 subdomains.
 */
export function buildDomainInfrastructurePrompt(params: {
  domain: string;
  dns: DomainDnsRecords;
  subdomains: string[];
}): string {
  const topSubdomains = params.subdomains.slice(0, 20);
  const lines: string[] = [
    "Based on these DNS records and subdomains, identify the likely hosting provider, email provider (e.g., Google Workspace, Microsoft 365), CDN, and any notable third-party services. Infer the organization's infrastructure footprint and any potential security postures (e.g., missing SPF/DMARC records).",
    '',
    `Target Domain: ${params.domain}`,
    '',
    'DNS Records:',
    `- A: ${params.dns.A.length > 0 ? params.dns.A.join(', ') : '(none)'}`,
    `- AAAA: ${params.dns.AAAA.length > 0 ? params.dns.AAAA.join(', ') : '(none)'}`,
    `- NS: ${params.dns.NS.length > 0 ? params.dns.NS.join(', ') : '(none)'}`,
    `- MX: ${
      params.dns.MX.length > 0
        ? params.dns.MX.map((m) => `${m.priority} ${m.exchange}`).join(', ')
        : '(none)'
    }`,
    `- TXT (${params.dns.TXT.length}):`,
  ];

  if (params.dns.TXT.length > 0) {
    for (const txt of params.dns.TXT) {
      lines.push(`  • ${txt}`);
    }
  } else {
    lines.push('  • (none)');
  }

  lines.push(
    '',
    `Discovered Subdomains (showing top ${topSubdomains.length} of ${params.subdomains.length}):`,
  );

  if (topSubdomains.length > 0) {
    for (const sub of topSubdomains) {
      lines.push(`- ${sub}`);
    }
  } else {
    lines.push('- (none discovered)');
  }

  lines.push(
    '',
    'Keep the analysis concise, structured, and grounded strictly in the observed records and subdomains.',
  );

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/domain-recon`.
 */
export async function runBackendDomainRecon(params: {
  domain: string;
  fetchImpl?: typeof fetch;
}): Promise<DomainReconResult> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 25_000);

  let res: Response;
  try {
    res = await fetchFn('/api/osint/domain-recon', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        domain: params.domain.trim(),
      }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    if (isAbort) {
      throw new Error('Domain recon request timed out after 25s.');
    }
    throw new Error(
      error instanceof Error
        ? `Network error running domain recon: ${error.message}`
        : 'Network error running domain recon.',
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
      'error' in json &&
      typeof (json as { error?: unknown }).error === 'string'
        ? (json as { error: string }).error
        : `Domain recon failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  const payload = (json ?? {}) as Partial<DomainReconResult>;
  return {
    domain: typeof payload.domain === 'string' ? payload.domain : params.domain.trim(),
    dns: {
      A: Array.isArray(payload.dns?.A) ? payload.dns.A : [],
      AAAA: Array.isArray(payload.dns?.AAAA) ? payload.dns.AAAA : [],
      MX: Array.isArray(payload.dns?.MX) ? payload.dns.MX : [],
      TXT: Array.isArray(payload.dns?.TXT) ? payload.dns.TXT : [],
      NS: Array.isArray(payload.dns?.NS) ? payload.dns.NS : [],
    },
    subdomains: Array.isArray(payload.subdomains) ? payload.subdomains : [],
    warnings: Array.isArray(payload.warnings) ? payload.warnings : [],
  };
}
