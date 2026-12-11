import { isPrivateOrReservedIp } from './webRecon';

export interface FaviconHashResult {
  domain: string;
  faviconUrl: string;
  hash: number;
  md5: string;
  contentType?: string | null;
  byteLength?: number;
}

export const FAVICON_HASH_ENDPOINT = '/api/osint/favicon-hash';
export const MAX_FAVICON_BYTES = 5 * 1024 * 1024; // 5 MB
export const FAVICON_USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';

export class FaviconHashError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'FaviconHashError';
    this.status = status;
    this.code = code;
  }
}

const DOMAIN_RE =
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

export function sanitizeFaviconDomain(
  rawDomain: unknown,
): { valid: true; domain: string } | { valid: false; error: string } {
  let cleaned =
    typeof rawDomain === 'string' ? rawDomain.trim().toLowerCase() : '';

  if (!cleaned) {
    return {
      valid: false,
      error: 'Enter a domain name to inspect its favicon (e.g., github.com).',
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
    !DOMAIN_RE.test(cleaned)
  ) {
    return {
      valid: false,
      error: 'Enter a valid public domain name (e.g., example.com).',
    };
  }

  return { valid: true, domain: cleaned };
}

function extractTagAttribute(attrs: string, name: string): string | null {
  const pattern = new RegExp(
    `\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>` + '`]+))',
    'i',
  );
  const match = attrs.match(pattern);
  if (!match) return null;
  return (match[1] ?? match[2] ?? match[3] ?? '').trim() || null;
}

/**
 * Parses HTML `<link>` tags to discover the site's favicon URL
 * (`rel="icon"` or `rel="shortcut icon"`), resolving relative hrefs against `pageUrl`.
 */
export function extractFaviconUrlFromHtml(
  html: string,
  pageUrl: string,
): string | null {
  if (!html || typeof html !== 'string') return null;

  const linkTagRegex = /<link\b([^>]*)>/gi;
  let bestUrl: string | null = null;
  let bestPriority = 0;

  let match: RegExpExecArray | null;
  while ((match = linkTagRegex.exec(html)) !== null) {
    const attrs = match[1] ?? '';
    const relRaw = extractTagAttribute(attrs, 'rel');
    const hrefRaw = extractTagAttribute(attrs, 'href');
    if (!relRaw || !hrefRaw) continue;

    const relTokens = relRaw
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);

    let priority = 0;
    if (relTokens.includes('shortcut') && relTokens.includes('icon')) {
      priority = 3;
    } else if (relTokens.includes('icon')) {
      priority = 2;
    } else if (relRaw.toLowerCase().includes('apple-touch-icon')) {
      priority = 1;
    }

    if (priority === 0 || priority <= bestPriority) continue;

    // Decode &amp; in href before URL resolution
    const cleanHref = hrefRaw.replace(/&amp;/gi, '&').trim();
    if (!cleanHref || /^javascript:/i.test(cleanHref) || /^data:/i.test(cleanHref)) {
      continue;
    }

    let resolved: URL;
    try {
      resolved = new URL(cleanHref, pageUrl);
    } catch {
      continue;
    }

    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
      continue;
    }

    const host = resolved.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (
      !host ||
      BLOCKED_HOSTNAMES.has(host) ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      isPrivateOrReservedIp(host)
    ) {
      continue;
    }

    bestUrl = resolved.toString();
    bestPriority = priority;
  }

  return bestUrl;
}

function startsWithAscii(bytes: Uint8Array, prefix: string): boolean {
  if (bytes.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) {
    if (bytes[i] !== prefix.charCodeAt(i)) return false;
  }
  return true;
}

/**
 * Verifies that downloaded favicon bytes look like an image/icon rather than
 * an HTML error page or empty response.
 */
export function isValidFaviconResponse(
  contentType: string | null,
  bytes: Uint8Array,
): boolean {
  if (bytes.byteLength === 0) return false;

  const ct = (contentType ?? '').toLowerCase().split(';')[0].trim();
  if (ct === 'text/html' || ct === 'application/xhtml+xml' || ct === 'application/json') {
    return false;
  }

  // Reject HTML markup even if served with wrong content-type
  const headText = new TextDecoder('utf-8', { fatal: false })
    .decode(bytes.subarray(0, Math.min(bytes.length, 256)))
    .trimStart()
    .toLowerCase();
  if (
    headText.startsWith('<!doctype html') ||
    headText.startsWith('<html') ||
    headText.startsWith('<head') ||
    headText.startsWith('<body')
  ) {
    return false;
  }

  if (ct.startsWith('image/')) {
    return true;
  }

  // Magic byte checks for common icon/image formats when Content-Type is generic or missing
  // ICO: 00 00 01 00 or CUR: 00 00 02 00
  if (
    bytes.length >= 4 &&
    bytes[0] === 0x00 &&
    bytes[1] === 0x00 &&
    (bytes[2] === 0x01 || bytes[2] === 0x02) &&
    bytes[3] === 0x00
  ) {
    return true;
  }
  // PNG: 89 50 4E 47
  if (
    bytes.length >= 4 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    return true;
  }
  // GIF: GIF8
  if (startsWithAscii(bytes, 'GIF8')) return true;
  // JPEG: FF D8 FF
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return true;
  }
  // BMP: BM
  if (startsWithAscii(bytes, 'BM')) return true;
  // WebP: RIFF....WEBP
  if (
    bytes.length >= 12 &&
    startsWithAscii(bytes, 'RIFF') &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return true;
  }
  // SVG
  if (headText.startsWith('<svg') || (headText.startsWith('<?xml') && headText.includes('<svg'))) {
    return true;
  }

  return false;
}

export function buildShodanFaviconUrl(hash: number): string {
  return `https://www.shodan.io/search?query=${encodeURIComponent(`http.favicon.hash:${hash}`)}`;
}

export function buildCensysFaviconUrl(md5: string): string {
  return `https://search.censys.io/search?resource=hosts&q=${encodeURIComponent(`services.http.response.favicons.md5_hash:${md5}`)}`;
}

/**
 * Frontend client helper calling `POST /api/osint/favicon-hash`.
 */
export async function runBackendFaviconHash(params: {
  domain: string;
  fetchImpl?: typeof fetch;
}): Promise<FaviconHashResult> {
  const sanitized = sanitizeFaviconDomain(params.domain);
  if (!sanitized.valid) {
    throw new Error(sanitized.error);
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const response = await fetchFn(FAVICON_HASH_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ domain: sanitized.domain }),
  });

  const payload = (await response.json().catch(() => null)) as
    | FaviconHashResult
    | { error?: string }
    | null;

  if (!response.ok) {
    const message =
      payload && 'error' in payload && typeof payload.error === 'string'
        ? payload.error
        : `Favicon hash calculation failed (HTTP ${response.status}).`;
    throw new Error(message);
  }

  if (
    !payload ||
    typeof payload !== 'object' ||
    typeof (payload as FaviconHashResult).faviconUrl !== 'string' ||
    typeof (payload as FaviconHashResult).hash !== 'number'
  ) {
    throw new Error('Server returned an invalid favicon hash response.');
  }

  return payload as FaviconHashResult;
}
