export interface WebTechnologyMatch {
  name: string;
  category: string;
}

export interface WebReconMeta {
  title: string | null;
  description: string | null;
  contentType?: string | null;
  finalUrl?: string;
}

export interface WebReconResult {
  url: string;
  status: number;
  headers: Record<string, string>;
  technologies: WebTechnologyMatch[];
  meta: WebReconMeta;
}

export type DnsLookupAllFn = (
  hostname: string,
) => Promise<Array<{ address: string; family?: number }>>;

export class WebReconError extends Error {
  status: number;
  code: string;
  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'WebReconError';
    this.status = status;
    this.code = code;
  }
}

const MAX_HTML_BYTES = 512 * 1024;
const MAX_REDIRECTS = 5;

function parseIpv4Octets(ip: string): number[] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

function isPrivateIpv4(ip: string): boolean {
  const o = parseIpv4Octets(ip);
  if (!o) return false;
  const [a, b] = o;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && o[2] === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15
  if (a >= 224) return true; // Multicast & reserved (224.0.0.0/4+)
  return false;
}

/**
 * Returns true when an IPv4 or IPv6 literal belongs to a loopback, private,
 * link-local, multicast, or reserved address range.
 */
export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return true;

  if (parseIpv4Octets(ip)) {
    return isPrivateIpv4(ip);
  }

  // IPv6 checks
  if (ip.includes(':')) {
    if (ip === '::' || ip === '::1' || ip === '0:0:0:0:0:0:0:1' || ip === '0:0:0:0:0:0:0:0') {
      return true;
    }
    // IPv4-mapped IPv6 e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1
    const v4Mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (v4Mapped) {
      return isPrivateIpv4(v4Mapped[1]);
    }
    const v4MappedHex = ip.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (v4MappedHex) {
      const hi = parseInt(v4MappedHex[1], 16);
      const lo = parseInt(v4MappedHex[2], 16);
      const dotted = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      return isPrivateIpv4(dotted);
    }
    // Unique local addresses fc00::/7 (fc.. / fd..)
    if (/^f[cd][0-9a-f]{2}:/.test(ip)) return true;
    // Link-local fe80::/10 (fe8.. - feb..)
    if (/^fe[89ab][0-9a-f]:/.test(ip)) return true;
    // Multicast ff00::/8
    if (ip.startsWith('ff')) return true;
    return false;
  }

  return false;
}

function isBlockedHostname(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!h) return true;
  if (
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h.endsWith('.local') ||
    h.endsWith('.internal') ||
    h.endsWith('.localdomain') ||
    h.endsWith('.home.arpa') ||
    h === 'metadata.google.internal' ||
    h === 'instance-data'
  ) {
    return true;
  }

  if (parseIpv4Octets(h) || h.includes(':')) {
    return isPrivateOrReservedIp(h);
  }

  // Require at least one dot for public DNS hostnames
  if (!h.includes('.')) return true;
  return false;
}

/**
 * Sanitizes and validates a target URL for web reconnaissance, rejecting
 * non-HTTP(S) schemes, embedded credentials, and private/local hosts (SSRF protection).
 */
export function sanitizeWebReconUrl(rawUrl: string): {
  valid: boolean;
  normalized: string;
  hostname?: string;
  error?: string;
} {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return {
      valid: false,
      normalized: '',
      error: 'Enter a website URL to scan (e.g., https://example.com).',
    };
  }

  // Reject explicit non-http(s) schemes before auto-prefixing https://
  const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//);
  const explicitSchemeNoSlashes =
    !schemeMatch && /^(?:javascript|data|file|vbscript|mailto|ftp|gopher):/i.test(trimmed);
  if (explicitSchemeNoSlashes) {
    return {
      valid: false,
      normalized: '',
      error: 'Only http:// and https:// URLs are supported.',
    };
  }

  const candidate = schemeMatch ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      valid: false,
      normalized: '',
      error: 'Enter a valid URL (e.g., https://example.com).',
    };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      valid: false,
      normalized: '',
      error: 'Only http:// and https:// URLs are supported.',
    };
  }

  if (parsed.username || parsed.password) {
    return {
      valid: false,
      normalized: '',
      error: 'URLs with embedded credentials are not allowed.',
    };
  }

  if (isBlockedHostname(parsed.hostname)) {
    return {
      valid: false,
      normalized: '',
      error:
        'Scanning localhost, private networks, or reserved IP addresses is blocked for security (SSRF protection).',
    };
  }

  return {
    valid: true,
    normalized: parsed.toString(),
    hostname: parsed.hostname.toLowerCase().replace(/^\[|\]$/g, ''),
  };
}

function decodeHtmlEntities(text: string): string {
  return text
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&#x27;/gi, "'")
    .replace(/&nbsp;/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

export function extractHtmlMeta(html: string): {
  title: string | null;
  description: string | null;
} {
  if (!html) return { title: null, description: null };

  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? decodeHtmlEntities(titleMatch[1]) || null : null;

  // Match <meta name="description" content="..."> in either attribute order, with og:description fallback
  const metaTagRegex = /<meta\s+[^>]*>/gi;
  let description: string | null = null;
  let ogDescription: string | null = null;

  let tagMatch: RegExpExecArray | null;
  while ((tagMatch = metaTagRegex.exec(html)) !== null) {
    const tag = tagMatch[0];
    const nameAttr = tag.match(/\b(?:name|property)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
    const contentAttr = tag.match(/\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
    if (!nameAttr || !contentAttr) continue;

    const key = (nameAttr[1] ?? nameAttr[2] ?? nameAttr[3] ?? '').trim().toLowerCase();
    const content = decodeHtmlEntities(
      contentAttr[1] ?? contentAttr[2] ?? contentAttr[3] ?? '',
    );
    if (!content) continue;

    if (key === 'description' && !description) {
      description = content;
    } else if (key === 'og:description' && !ogDescription) {
      ogDescription = content;
    }
  }

  return {
    title,
    description: description ?? ogDescription,
  };
}

interface TechSignature {
  name: string;
  category: string;
  test: (headersLower: Record<string, string>, html: string) => boolean;
}

const TECH_SIGNATURES: readonly TechSignature[] = [
  // CMS
  {
    name: 'WordPress',
    category: 'CMS',
    test: (h, html) =>
      /wp-content|wp-includes/i.test(html) ||
      /<meta[^>]+generator[^>]+wordpress/i.test(html) ||
      (h['link'] ?? '').toLowerCase().includes('api.w.org'),
  },
  {
    name: 'Drupal',
    category: 'CMS',
    test: (h, html) =>
      /drupal\.settings|\/sites\/default\/files\/|drupal\.js/i.test(html) ||
      /<meta[^>]+generator[^>]+drupal/i.test(html) ||
      (h['x-generator'] ?? '').toLowerCase().includes('drupal') ||
      'x-drupal-cache' in h,
  },
  {
    name: 'Joomla',
    category: 'CMS',
    test: (_h, html) =>
      /<meta[^>]+generator[^>]+joomla/i.test(html) ||
      /\/media\/jui\/|\/components\/com_/i.test(html),
  },
  {
    name: 'Shopify',
    category: 'CMS',
    test: (h, html) =>
      /cdn\.shopify\.com|Shopify\.theme/i.test(html) || 'x-shopid' in h,
  },
  {
    name: 'Webflow',
    category: 'CMS',
    test: (_h, html) =>
      /data-wf-site|webflow\.js|<meta[^>]+generator[^>]+webflow/i.test(html),
  },
  {
    name: 'Ghost',
    category: 'CMS',
    test: (_h, html) => /<meta[^>]+generator[^>]+ghost/i.test(html),
  },

  // Frameworks
  {
    name: 'React',
    category: 'Framework',
    test: (_h, html) =>
      /_reactRoot|data-reactroot|data-reactid|__REACT_DEVTOOLS_GLOBAL_HOOK__|react-dom(?:\.production)?(?:\.min)?\.js/i.test(
        html,
      ),
  },
  {
    name: 'Next.js',
    category: 'Framework',
    test: (h, html) =>
      /__NEXT_DATA__|\/_next\/static\//i.test(html) ||
      (h['x-powered-by'] ?? '').toLowerCase().includes('next.js'),
  },
  {
    name: 'Vue.js',
    category: 'Framework',
    test: (_h, html) =>
      /\bdata-v-[a-f0-9]{4,}\b|__VUE__|vue(?:\.runtime|\.global)?(?:\.min)?\.js/i.test(
        html,
      ),
  },
  {
    name: 'Nuxt.js',
    category: 'Framework',
    test: (_h, html) => /__NUXT__|\/_nuxt\//i.test(html),
  },
  {
    name: 'Angular',
    category: 'Framework',
    test: (_h, html) =>
      /\bng-version\s*=|\b_ngcontent-|\bng-app\s*=/i.test(html),
  },
  {
    name: 'Svelte',
    category: 'Framework',
    test: (_h, html) => /__sveltekit|\bsvelte-[a-z0-9]{5,}\b/i.test(html),
  },
  {
    name: 'Astro',
    category: 'Framework',
    test: (_h, html) =>
      /<astro-island\b|<meta[^>]+generator[^>]+astro/i.test(html),
  },
  {
    name: 'jQuery',
    category: 'Library',
    test: (_h, html) => /jquery(?:-\d[\d.]*)?(?:\.min)?\.js/i.test(html),
  },
  {
    name: 'Bootstrap',
    category: 'Library',
    test: (_h, html) => /bootstrap(?:\.bundle)?(?:\.min)?\.(?:css|js)/i.test(html),
  },
  {
    name: 'Tailwind CSS',
    category: 'Library',
    test: (_h, html) => /tailwindcss|cdn\.tailwindcss\.com/i.test(html),
  },

  // Hosting / CDN
  {
    name: 'Cloudflare',
    category: 'Hosting/CDN',
    test: (h, html) =>
      'cf-ray' in h ||
      'cf-cache-status' in h ||
      (h['server'] ?? '').toLowerCase().includes('cloudflare') ||
      /cdnjs\.cloudflare\.com|challenges\.cloudflare\.com/i.test(html),
  },
  {
    name: 'AWS',
    category: 'Hosting/CDN',
    test: (h, html) =>
      'x-amz-cf-id' in h ||
      'x-amzn-requestid' in h ||
      'x-amz-request-id' in h ||
      (h['via'] ?? '').toLowerCase().includes('cloudfront') ||
      (h['server'] ?? '').toLowerCase().includes('amazons3') ||
      /\.amazonaws\.com|cloudfront\.net/i.test(html),
  },
  {
    name: 'Vercel',
    category: 'Hosting/CDN',
    test: (h) =>
      'x-vercel-id' in h ||
      'x-vercel-cache' in h ||
      (h['server'] ?? '').toLowerCase().includes('vercel'),
  },
  {
    name: 'Netlify',
    category: 'Hosting/CDN',
    test: (h) =>
      'x-nf-request-id' in h ||
      (h['server'] ?? '').toLowerCase().includes('netlify'),
  },
  {
    name: 'Fastly',
    category: 'Hosting/CDN',
    test: (h) =>
      'x-fastly-request-id' in h ||
      (h['x-served-by'] ?? '').toLowerCase().includes('cache-'),
  },
  {
    name: 'GitHub Pages',
    category: 'Hosting/CDN',
    test: (h) =>
      'x-github-request-id' in h ||
      (h['server'] ?? '').toLowerCase().includes('github.com'),
  },

  // Server / Runtime
  {
    name: 'Nginx',
    category: 'Server',
    test: (h) => (h['server'] ?? '').toLowerCase().includes('nginx'),
  },
  {
    name: 'Apache',
    category: 'Server',
    test: (h) => (h['server'] ?? '').toLowerCase().includes('apache'),
  },
  {
    name: 'Express',
    category: 'Server',
    test: (h) => (h['x-powered-by'] ?? '').toLowerCase().includes('express'),
  },
  {
    name: 'PHP',
    category: 'Server',
    test: (h) => (h['x-powered-by'] ?? '').toLowerCase().includes('php'),
  },
  {
    name: 'ASP.NET',
    category: 'Server',
    test: (h) =>
      (h['x-powered-by'] ?? '').toLowerCase().includes('asp.net') ||
      'x-aspnet-version' in h,
  },

  // Analytics
  {
    name: 'Google Analytics',
    category: 'Analytics',
    test: (_h, html) =>
      /\bgtag\s*\(|googletagmanager\.com\/gtag|google-analytics\.com\/(?:analytics|ga)\.js|\bUA-\d{4,}-\d+\b|\bG-[A-Z0-9]{6,}\b/.test(
        html,
      ),
  },
  {
    name: 'Google Tag Manager',
    category: 'Analytics',
    test: (_h, html) =>
      /googletagmanager\.com\/gtm\.js|\bGTM-[A-Z0-9]{4,}\b/.test(html),
  },
  {
    name: 'Facebook Pixel',
    category: 'Analytics',
    test: (_h, html) =>
      /connect\.facebook\.net\/[^"'\s]*fbevents\.js|\bfbq\s*\(|facebook\.com\/tr\?id=/i.test(
        html,
      ),
  },
  {
    name: 'Plausible Analytics',
    category: 'Analytics',
    test: (_h, html) => /plausible\.io\/js\//i.test(html),
  },
  {
    name: 'Hotjar',
    category: 'Analytics',
    test: (_h, html) => /static\.hotjar\.com/i.test(html),
  },
];

export function detectTechnologies(
  headers: Record<string, string>,
  html: string,
): WebTechnologyMatch[] {
  const headersLower: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    headersLower[k.toLowerCase()] = v;
  }

  const detected: WebTechnologyMatch[] = [];
  const seen = new Set<string>();

  for (const sig of TECH_SIGNATURES) {
    if (sig.test(headersLower, html)) {
      const key = sig.name.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        detected.push({ name: sig.name, category: sig.category });
      }
    }
  }

  return detected;
}

async function readBoundedText(res: Response, maxBytes: number): Promise<string> {
  if (!res.body) {
    const full = await res.text().catch(() => '');
    return full.slice(0, maxBytes);
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let totalBytes = 0;
  let result = '';

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        const overflow = totalBytes - maxBytes;
        const sliceLen = Math.max(0, value.byteLength - overflow);
        if (sliceLen > 0) {
          result += decoder.decode(value.subarray(0, sliceLen), { stream: false });
        }
        await reader.cancel().catch(() => {});
        break;
      }
      result += decoder.decode(value, { stream: true });
    }
    result += decoder.decode();
  } catch {
    // Return partial body read so far if stream aborts mid-way
  }
  return result;
}

async function assertHostnameResolvesPublic(
  hostname: string,
  dnsLookup?: DnsLookupAllFn,
): Promise<void> {
  if (!dnsLookup) return;
  if (parseIpv4Octets(hostname) || hostname.includes(':')) {
    if (isPrivateOrReservedIp(hostname)) {
      throw new WebReconError(
        'Target resolves to a private or reserved IP address (SSRF protection).',
        400,
        'SSRF_BLOCKED',
      );
    }
    return;
  }

  let records: Array<{ address: string }>;
  try {
    records = await dnsLookup(hostname);
  } catch {
    // Let fetch handle unresolvable hostnames gracefully as unreachable
    return;
  }

  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new WebReconError(
        `Target host "${hostname}" resolves to a private/reserved IP (${rec.address}) and is blocked (SSRF protection).`,
        400,
        'SSRF_BLOCKED',
      );
    }
  }
}

export async function runWebRecon(params: {
  url: string;
  fetchImpl?: typeof fetch;
  dnsLookup?: DnsLookupAllFn;
  timeoutMs?: number;
}): Promise<WebReconResult> {
  const {
    url,
    fetchImpl = fetch,
    dnsLookup,
    timeoutMs = 10_000,
  } = params;

  const initial = sanitizeWebReconUrl(url);
  if (!initial.valid) {
    throw new WebReconError(
      initial.error || 'Invalid URL.',
      400,
      'INVALID_URL',
    );
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let currentUrl = initial.normalized;
  let currentHostname = initial.hostname ?? '';
  let res: Response | null = null;

  try {
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      await assertHostnameResolvesPublic(currentHostname, dnsLookup);

      res = await fetchImpl(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        headers: {
          'User-Agent':
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
          Accept:
            'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.9',
        },
        signal: controller.signal,
      });

      const isRedirect =
        res.status >= 300 && res.status < 400 && res.headers.has('location');
      if (!isRedirect) break;

      const location = res.headers.get('location') ?? '';
      let resolvedNext: string;
      try {
        resolvedNext = new URL(location, currentUrl).toString();
      } catch {
        break;
      }

      const nextCheck = sanitizeWebReconUrl(resolvedNext);
      if (!nextCheck.valid) {
        throw new WebReconError(
          nextCheck.error || 'Redirect target blocked by SSRF protection.',
          400,
          'SSRF_BLOCKED',
        );
      }

      currentUrl = nextCheck.normalized;
      currentHostname = nextCheck.hostname ?? '';
      if (hop === MAX_REDIRECTS) {
        throw new WebReconError(
          'Too many HTTP redirects while scanning target URL.',
          502,
          'TOO_MANY_REDIRECTS',
        );
      }
    }
  } catch (error) {
    if (error instanceof WebReconError) throw error;
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new WebReconError(
      isAbort
        ? `Target website timed out after ${Math.round(timeoutMs / 1000)}s.`
        : error instanceof Error
          ? `Target website unreachable: ${error.message}`
          : 'Target website unreachable.',
      isAbort ? 504 : 502,
      isAbort ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_UNREACHABLE',
    );
  } finally {
    clearTimeout(timer);
  }

  if (!res) {
    throw new WebReconError('No response received from target URL.', 502, 'UPSTREAM_UNREACHABLE');
  }

  const headers: Record<string, string> = {};
  res.headers.forEach((value, key) => {
    headers[key] = value;
  });

  const contentType = headers['content-type'] ?? null;
  const looksLikeHtml =
    !contentType ||
    /text\/html|application\/xhtml\+xml/i.test(contentType);

  let html = '';
  if (looksLikeHtml) {
    html = await readBoundedText(res, MAX_HTML_BYTES);
  } else {
    await res.body?.cancel().catch(() => {});
  }

  const extractedMeta = looksLikeHtml
    ? extractHtmlMeta(html)
    : { title: null, description: null };
  const technologies = detectTechnologies(headers, html);

  return {
    url: initial.normalized,
    status: res.status,
    headers,
    technologies,
    meta: {
      title: extractedMeta.title,
      description: extractedMeta.description,
      contentType,
      finalUrl: currentUrl,
    },
  };
}

const SECURITY_HEADERS_TO_CHECK = [
  'content-security-policy',
  'strict-transport-security',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
] as const;

/**
 * Builds the LLM architecture and security posture analysis prompt.
 */
export function buildWebArchitecturePrompt(recon: WebReconResult): string {
  const headersLower = new Set(
    Object.keys(recon.headers).map((k) => k.toLowerCase()),
  );
  const missingSecurity = SECURITY_HEADERS_TO_CHECK.filter(
    (h) => !headersLower.has(h),
  );

  const lines: string[] = [
    "Based on this tech stack and HTTP headers, infer the organization's technical maturity, likely hosting environment, and potential security posture. Highlight any outdated technologies or missing security headers (e.g., CSP, HSTS).",
    '',
    `Target URL: ${recon.meta.finalUrl || recon.url}`,
    `HTTP Status: ${recon.status}`,
    `Page Title: ${recon.meta.title ?? '(none)'}`,
    `Meta Description: ${recon.meta.description ?? '(none)'}`,
    '',
    `Detected Technologies (${recon.technologies.length}):`,
  ];

  if (recon.technologies.length > 0) {
    for (const tech of recon.technologies) {
      lines.push(`- ${tech.name} [${tech.category}]`);
    }
  } else {
    lines.push('- (none detected from signatures)');
  }

  lines.push(
    '',
    `Missing Common Security Headers: ${missingSecurity.length > 0 ? missingSecurity.join(', ') : 'None missing'}`,
    '',
    'HTTP Response Headers:',
  );

  const headerEntries = Object.entries(recon.headers).slice(0, 40);
  if (headerEntries.length > 0) {
    for (const [key, val] of headerEntries) {
      lines.push(`- ${key}: ${val.slice(0, 240)}`);
    }
  } else {
    lines.push('- (no headers returned)');
  }

  lines.push(
    '',
    'Keep the analysis concise, structured, and grounded strictly in the observed headers and detected stack.',
  );

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/web-recon`.
 */
export async function runBackendWebRecon(params: {
  url: string;
  fetchImpl?: typeof fetch;
}): Promise<WebReconResult> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20_000);

  let res: Response;
  try {
    res = await fetchFn('/api/osint/web-recon', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: params.url.trim() }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new Error(
      isAbort
        ? 'Web stack scan timed out after 20s.'
        : error instanceof Error
          ? `Network error running web recon: ${error.message}`
          : 'Network error running web recon.',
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
        : `Web recon failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  return json as WebReconResult;
}
