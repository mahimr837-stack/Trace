import { isPrivateOrReservedIp } from './webRecon';

export interface TakeoverProviderSignature {
  provider: string;
  cnamePatterns: readonly string[];
  fingerprints: readonly string[];
}

export interface TakeoverCheckResult {
  subdomain: string;
  cname: string | null;
  provider: string | null;
  isVulnerable: boolean;
  statusMessage: string;
  evidence: string;
  httpStatus?: number | null;
  checkedUrl?: string | null;
}

export const TAKEOVER_CHECK_ENDPOINT = '/api/osint/subdomain-takeover';
export const TAKEOVER_USER_AGENT =
  'Mozilla/5.0 (compatible; Traceboard-OSINT/1.0)';

export const TAKEOVER_IMPACT_ANALYSIS_PROMPT =
  'Based on this subdomain takeover, explain the real-world impact. If a hacker takes over this subdomain, what can they do? (e.g., steal cookies, bypass CSP, host phishing pages, intercept password reset emails). How severe is this for the target organization?';

export const VULNERABLE_PROVIDERS: readonly TakeoverProviderSignature[] = [
  {
    provider: 'AWS S3',
    cnamePatterns: ['amazonaws.com', 's3-website'],
    fingerprints: [
      'NoSuchBucket',
      'The specified bucket does not exist',
    ],
  },
  {
    provider: 'GitHub Pages',
    cnamePatterns: ['github.io'],
    fingerprints: [
      "There isn't a GitHub Pages site here",
      'For root URLs (like http://example.com/) you must provide an index.html file',
    ],
  },
  {
    provider: 'Heroku',
    cnamePatterns: ['herokuapp.com', 'herokudns.com'],
    fingerprints: [
      'No such app',
      'There is no app configured at that hostname',
      'herokucdn.com/error-pages/no-such-app.html',
    ],
  },
  {
    provider: 'Azure App Service',
    cnamePatterns: ['azurewebsites.net', 'cloudapp.azure.com', 'azureedge.net'],
    fingerprints: [
      '404 Web Site not found',
      'Error 404 - Web app not found',
      'The resource you are looking for has been removed',
    ],
  },
  {
    provider: 'Shopify',
    cnamePatterns: ['shops.myshopify.com', 'myshopify.com', 'shopify.com'],
    fingerprints: [
      'Sorry, this shop is currently unavailable',
      'Only one step left!',
    ],
  },
  {
    provider: 'Fastly',
    cnamePatterns: ['fastly.net'],
    fingerprints: ['Fastly error: unknown domain'],
  },
  {
    provider: 'Netlify',
    cnamePatterns: ['netlify.app', 'netlify.com'],
    fingerprints: ['Not Found - Request ID'],
  },
  {
    provider: 'Surge.sh',
    cnamePatterns: ['surge.sh'],
    fingerprints: ['project not found'],
  },
  {
    provider: 'Pantheon',
    cnamePatterns: ['pantheonsite.io'],
    fingerprints: [
      'The gods are wise, but do not know of the site which you seek',
    ],
  },
  {
    provider: 'Tumblr',
    cnamePatterns: ['domains.tumblr.com'],
    fingerprints: [
      "There's nothing here.",
      "Whatever you were looking for doesn't currently exist at this address",
    ],
  },
  {
    provider: 'Zendesk',
    cnamePatterns: ['zendesk.com'],
    fingerprints: ['Help Center Closed'],
  },
];

export class TakeoverCheckError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'TakeoverCheckError';
    this.status = status;
    this.code = code;
  }
}

const HOSTNAME_RE =
  /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  '0.0.0.0',
  '::1',
  'metadata.google.internal',
]);

export function sanitizeSubdomainInput(
  rawSubdomain: unknown,
): { valid: true; subdomain: string } | { valid: false; error: string } {
  let cleaned =
    typeof rawSubdomain === 'string' ? rawSubdomain.trim().toLowerCase() : '';

  if (!cleaned) {
    return {
      valid: false,
      error: 'Enter a subdomain to check (e.g., docs.example.com).',
    };
  }

  cleaned = cleaned.replace(/^https?:\/\//, '');
  cleaned = cleaned.split(/[/?#]/)[0] ?? '';
  cleaned = cleaned.replace(/:\d+$/, '');
  cleaned = cleaned.replace(/^\.+|\.+$/g, '');

  if (
    !cleaned ||
    BLOCKED_HOSTNAMES.has(cleaned) ||
    cleaned.endsWith('.local') ||
    cleaned.endsWith('.internal') ||
    cleaned.endsWith('.localhost') ||
    isPrivateOrReservedIp(cleaned) ||
    !HOSTNAME_RE.test(cleaned)
  ) {
    return {
      valid: false,
      error: 'Enter a valid public subdomain (e.g., app.example.com).',
    };
  }

  return { valid: true, subdomain: cleaned };
}

/**
 * Matches a CNAME target against known takeover-prone third-party providers.
 */
export function matchVulnerableProvider(
  cname: string,
): TakeoverProviderSignature | null {
  const normalized = cname.trim().toLowerCase().replace(/\.+$/, '');
  if (!normalized) return null;

  for (const sig of VULNERABLE_PROVIDERS) {
    for (const pattern of sig.cnamePatterns) {
      const p = pattern.toLowerCase();
      if (
        normalized === p ||
        normalized.endsWith(`.${p}`) ||
        (p === 's3-website' && normalized.includes('s3-website'))
      ) {
        return sig;
      }
    }
  }

  return null;
}

/**
 * Searches an HTTP response body for any unclaimed-service fingerprint belonging
 * to the matched provider and returns an evidence snippet if found.
 */
export function findUnclaimedFingerprint(
  bodyText: string,
  provider: TakeoverProviderSignature,
): string | null {
  if (!bodyText) return null;
  const lowerBody = bodyText.toLowerCase();

  for (const fp of provider.fingerprints) {
    const idx = lowerBody.indexOf(fp.toLowerCase());
    if (idx !== -1) {
      const start = Math.max(0, idx - 60);
      const end = Math.min(bodyText.length, idx + fp.length + 120);
      const rawSnippet = bodyText
        .slice(start, end)
        .replace(/<[^>]+>/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();
      return rawSnippet || fp;
    }
  }

  return null;
}

function getErrorCode(error: unknown): string {
  if (error && typeof error === 'object' && 'code' in error) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === 'string') return code;
  }
  return '';
}

async function resolveCnameWithTimeout(
  resolveCname: (hostname: string) => Promise<string[]>,
  hostname: string,
  timeoutMs: number,
): Promise<string[]> {
  return await new Promise<string[]>((resolve, reject) => {
    const timer = setTimeout(() => {
      const err = new Error(`DNS CNAME lookup timed out after ${timeoutMs}ms`);
      (err as Error & { code?: string }).code = 'ETIMEOUT';
      reject(err);
    }, timeoutMs);

    resolveCname(hostname).then(
      (records) => {
        clearTimeout(timer);
        resolve(records);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      },
    );
  });
}

async function probeSubdomainHttp(params: {
  subdomain: string;
  fetchFn: typeof fetch;
  timeoutMs: number;
}): Promise<{ status: number; body: string; url: string }> {
  const urls = [`https://${params.subdomain}/`, `http://${params.subdomain}/`];
  let lastError: unknown = null;

  for (const url of urls) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), params.timeoutMs);
    try {
      const response = await params.fetchFn(url, {
        method: 'GET',
        headers: {
          'User-Agent': TAKEOVER_USER_AGENT,
          Accept: 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8',
        },
        redirect: 'follow',
        signal: controller.signal,
      });

      const fullText = await response.text();
      return {
        status: response.status,
        body: fullText.slice(0, 262_144),
        url: response.url || url,
      };
    } catch (err) {
      lastError = err;
    } finally {
      clearTimeout(timer);
    }
  }

  throw lastError ?? new Error('HTTP probe failed.');
}

/**
 * Checks whether a subdomain has a dangling CNAME pointing to an unclaimed
 * third-party cloud service.
 */
export async function runSubdomainTakeoverCheck(params: {
  subdomain: string;
  resolveCname: (hostname: string) => Promise<string[]>;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<TakeoverCheckResult> {
  const sanitized = sanitizeSubdomainInput(params.subdomain);
  if (!sanitized.valid) {
    throw new TakeoverCheckError(sanitized.error, 400, 'INVALID_SUBDOMAIN');
  }

  const subdomain = sanitized.subdomain;
  const timeoutMs = params.timeoutMs ?? 6_000;
  const fetchFn = params.fetchImpl ?? fetch;

  let cnames: string[] = [];
  try {
    cnames = await resolveCnameWithTimeout(
      params.resolveCname,
      subdomain,
      timeoutMs,
    );
  } catch (err) {
    const code = getErrorCode(err);
    if (code === 'ENOTFOUND') {
      return {
        subdomain,
        cname: null,
        provider: null,
        isVulnerable: false,
        statusMessage: 'Not Vulnerable (NXDOMAIN)',
        evidence: `DNS lookup returned NXDOMAIN — no active DNS record exists for ${subdomain}.`,
      };
    }
    if (code === 'ENODATA' || code === 'ENODATA_CNAME') {
      return {
        subdomain,
        cname: null,
        provider: null,
        isVulnerable: false,
        statusMessage: 'Not Vulnerable (No CNAME)',
        evidence: `No CNAME record exists for ${subdomain}.`,
      };
    }
    if (code === 'ETIMEOUT') {
      throw new TakeoverCheckError(
        `DNS CNAME lookup timed out after ${timeoutMs}ms.`,
        504,
        'DNS_TIMEOUT',
      );
    }
    return {
      subdomain,
      cname: null,
      provider: null,
      isVulnerable: false,
      statusMessage: 'Not Vulnerable (No CNAME)',
      evidence: `Unable to resolve CNAME for ${subdomain} (${code || (err instanceof Error ? err.message : 'DNS lookup error')}).`,
    };
  }

  const firstCname =
    Array.isArray(cnames) && typeof cnames[0] === 'string'
      ? cnames[0].trim().toLowerCase().replace(/\.+$/, '')
      : '';

  if (!firstCname) {
    return {
      subdomain,
      cname: null,
      provider: null,
      isVulnerable: false,
      statusMessage: 'Not Vulnerable (No CNAME)',
      evidence: `No CNAME record exists for ${subdomain}.`,
    };
  }

  const matchedProvider = matchVulnerableProvider(firstCname);
  if (!matchedProvider) {
    return {
      subdomain,
      cname: firstCname,
      provider: null,
      isVulnerable: false,
      statusMessage: 'Not Vulnerable (Non-Dangling Service)',
      evidence: `CNAME points to ${firstCname}, which does not match known takeover-prone third-party providers.`,
    };
  }

  try {
    const probe = await probeSubdomainHttp({
      subdomain,
      fetchFn,
      timeoutMs,
    });

    const matchedEvidence = findUnclaimedFingerprint(
      probe.body,
      matchedProvider,
    );

    if (matchedEvidence) {
      return {
        subdomain,
        cname: firstCname,
        provider: matchedProvider.provider,
        isVulnerable: true,
        statusMessage: 'VULNERABLE (DANGLING)',
        evidence: matchedEvidence,
        httpStatus: probe.status,
        checkedUrl: probe.url,
      };
    }

    return {
      subdomain,
      cname: firstCname,
      provider: matchedProvider.provider,
      isVulnerable: false,
      statusMessage: 'SECURE (Claimed Service)',
      evidence: `CNAME points to ${matchedProvider.provider} (${firstCname}), HTTP ${probe.status} returned with no unclaimed service fingerprint.`,
      httpStatus: probe.status,
      checkedUrl: probe.url,
    };
  } catch (err) {
    const isAbort = err instanceof Error && err.name === 'AbortError';
    return {
      subdomain,
      cname: firstCname,
      provider: matchedProvider.provider,
      isVulnerable: false,
      statusMessage: isAbort
        ? 'Inconclusive (HTTP Timeout)'
        : 'Inconclusive (HTTP Unreachable)',
      evidence: isAbort
        ? `CNAME points to ${matchedProvider.provider} (${firstCname}), but HTTP check timed out after ${timeoutMs}ms.`
        : `CNAME points to ${matchedProvider.provider} (${firstCname}), but HTTP probe could not connect (${err instanceof Error ? err.message : 'network error'}).`,
    };
  }
}

/**
 * Builds the LLM exploit-impact & risk-severity synthesis prompt.
 */
export function buildTakeoverImpactPrompt(result: TakeoverCheckResult): string {
  const lines = [
    TAKEOVER_IMPACT_ANALYSIS_PROMPT,
    '',
    'Subdomain Takeover Audit Findings:',
    `- Subdomain: ${result.subdomain}`,
    `- CNAME Target: ${result.cname ?? 'None'}`,
    `- Third-Party Provider: ${result.provider ?? 'None matched'}`,
    `- Status: ${result.isVulnerable ? 'VULNERABLE (DANGLING)' : result.statusMessage}`,
    `- HTTP Status: ${result.httpStatus ?? 'N/A'}`,
    `- Evidence: ${result.evidence}`,
  ];

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/subdomain-takeover`.
 */
export async function runBackendTakeoverCheck(params: {
  subdomain: string;
  fetchImpl?: typeof fetch;
}): Promise<TakeoverCheckResult> {
  const sanitized = sanitizeSubdomainInput(params.subdomain);
  if (!sanitized.valid) {
    throw new Error(sanitized.error);
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const response = await fetchFn(TAKEOVER_CHECK_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ subdomain: sanitized.subdomain }),
  });

  const payload = (await response.json().catch(() => null)) as
    | TakeoverCheckResult
    | { error?: string }
    | null;

  if (!response.ok) {
    const message =
      payload && 'error' in payload && typeof payload.error === 'string'
        ? payload.error
        : `Subdomain takeover check failed (HTTP ${response.status}).`;
    throw new Error(message);
  }

  if (
    !payload ||
    typeof payload !== 'object' ||
    typeof (payload as TakeoverCheckResult).isVulnerable !== 'boolean'
  ) {
    throw new Error('Server returned an invalid takeover check response.');
  }

  return payload as TakeoverCheckResult;
}
