import crypto from 'node:crypto';
import murmurhash3js from 'murmurhash3js';
import {
  extractFaviconUrlFromHtml,
  FAVICON_USER_AGENT,
  FaviconHashError,
  isValidFaviconResponse,
  MAX_FAVICON_BYTES,
  sanitizeFaviconDomain,
  type FaviconHashResult,
} from './faviconHash';
import { safeFetch, SafeFetchError } from './safeFetch';
import type { DnsLookupAllFn } from './webRecon';

/**
 * Formats raw favicon bytes into RFC 2045 base64 (76-character lines separated
 * by `\n` with a trailing `\n`), matching Python's `codecs.encode(raw, 'base64')`
 * used by Shodan's `http.favicon.hash`.
 */
export function formatShodanBase64(bytes: Uint8Array | Buffer): string {
  const b64 = Buffer.from(bytes).toString('base64');
  if (!b64) return '';
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 76) {
    lines.push(b64.slice(i, i + 76));
  }
  return `${lines.join('\n')}\n`;
}

/**
 * Calculates the signed 32-bit MurmurHash3 (seed=0) of Shodan-formatted base64
 * favicon bytes, matching Shodan's `http.favicon.hash` query filter.
 */
export function computeShodanFaviconHash(bytes: Uint8Array | Buffer): number {
  const shodanB64 = formatShodanBase64(bytes);
  const unsigned = murmurhash3js.x86.hash32(shodanB64, 0);
  // Convert unsigned 32-bit integer to signed 32-bit integer (matching Python mmh3.hash)
  return unsigned | 0;
}

/**
 * Calculates the lowercase hex MD5 hash of the raw favicon bytes
 * (matching Censys `services.http.response.favicons.md5_hash`).
 */
export function computeFaviconMd5(bytes: Uint8Array | Buffer): string {
  return crypto.createHash('md5').update(bytes).digest('hex');
}

async function downloadFaviconCandidate(params: {
  url: string;
  timeoutMs: number;
  maxBytes: number;
  fetchImpl?: typeof fetch;
  dnsLookup?: DnsLookupAllFn;
}): Promise<{
  finalUrl: string;
  bytes: Buffer;
  contentType: string | null;
} | null> {
  let response: Response;
  try {
    response = await safeFetch(params.url, {
      method: 'GET',
      headers: {
        'User-Agent': FAVICON_USER_AGENT,
        Accept: 'image/avif,image/webp,image/apng,image/x-icon,image/*,*/*;q=0.8',
      },
      timeoutMs: params.timeoutMs,
      maxBytes: params.maxBytes,
      label: 'Favicon Fetch',
      fetchImpl: params.fetchImpl,
      dnsLookup: params.dnsLookup,
    });
  } catch (err) {
    if (err instanceof SafeFetchError) {
      if (err.code === 'RESPONSE_TOO_LARGE') {
        throw new FaviconHashError(
          'Favicon file exceeds maximum allowed size (5 MB).',
          413,
          'FAVICON_TOO_LARGE',
        );
      }
      if (err.code === 'UPSTREAM_TIMEOUT') {
        const abortErr = new Error(err.message);
        abortErr.name = 'AbortError';
        throw abortErr;
      }
      if (err.code === 'SSRF_BLOCKED' || err.code === 'INVALID_URL') {
        return null;
      }
    }
    throw err;
  }

  if (!response.ok) {
    if (response.body) void response.body.cancel().catch(() => {});
    return null;
  }

  const arr = await response.arrayBuffer();
  if (arr.byteLength > params.maxBytes) {
    throw new FaviconHashError(
      'Favicon file exceeds maximum allowed size (5 MB).',
      413,
      'FAVICON_TOO_LARGE',
    );
  }

  const bytes = Buffer.from(arr);
  const contentType = response.headers.get('content-type');
  if (!isValidFaviconResponse(contentType, bytes)) {
    return null;
  }

  return {
    finalUrl: response.url || params.url,
    bytes,
    contentType,
  };
}

/**
 * Discovers a domain's favicon (from HTML `<link rel="icon">` or `/favicon.ico`),
 * downloads it, and computes both Shodan MurmurHash3 (mmh3) and Censys MD5 hashes.
 */
export async function fetchAndHashFavicon(params: {
  domain: string;
  timeoutMs?: number;
  maxBytes?: number;
  fetchImpl?: typeof fetch;
  dnsLookup?: DnsLookupAllFn;
}): Promise<FaviconHashResult> {
  const sanitized = sanitizeFaviconDomain(params.domain);
  if (!sanitized.valid) {
    throw new FaviconHashError(sanitized.error, 400, 'INVALID_DOMAIN');
  }

  const timeoutMs = params.timeoutMs ?? 10_000;
  const maxBytes = params.maxBytes ?? MAX_FAVICON_BYTES;
  const pageUrl = `https://${sanitized.domain}/`;
  const fallbackFaviconUrl = `https://${sanitized.domain}/favicon.ico`;

  let discoveredUrl: string | null = null;
  let timedOut = false;

  try {
    const htmlRes = await safeFetch(pageUrl, {
      method: 'GET',
      headers: {
        'User-Agent': FAVICON_USER_AGENT,
        Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.8',
      },
      timeoutMs,
      maxBytes: 512 * 1024,
      label: 'Favicon Page Discovery',
      fetchImpl: params.fetchImpl,
      dnsLookup: params.dnsLookup,
    });
    if (htmlRes.ok) {
      const html = await htmlRes.text();
      discoveredUrl = extractFaviconUrlFromHtml(
        html.slice(0, 200_000),
        htmlRes.url || pageUrl,
      );
    } else if (htmlRes.body) {
      void htmlRes.body.cancel().catch(() => {});
    }
  } catch (err) {
    if (
      (err instanceof SafeFetchError && err.code === 'UPSTREAM_TIMEOUT') ||
      (err instanceof Error && err.name === 'AbortError')
    ) {
      timedOut = true;
    }
  }

  const candidates: string[] = [];
  if (discoveredUrl) candidates.push(discoveredUrl);
  if (!candidates.includes(fallbackFaviconUrl)) {
    candidates.push(fallbackFaviconUrl);
  }

  let downloaded: {
    finalUrl: string;
    bytes: Buffer;
    contentType: string | null;
  } | null = null;

  for (const candidateUrl of candidates) {
    try {
      downloaded = await downloadFaviconCandidate({
        url: candidateUrl,
        timeoutMs,
        maxBytes,
        fetchImpl: params.fetchImpl,
        dnsLookup: params.dnsLookup,
      });
      if (downloaded) break;
    } catch (err) {
      if (err instanceof FaviconHashError) {
        throw err;
      }
      if (err instanceof Error && err.name === 'AbortError') {
        timedOut = true;
      }
    }
  }

  if (!downloaded) {
    if (timedOut) {
      throw new FaviconHashError(
        `Favicon fetch timed out for "${sanitized.domain}" after ${timeoutMs}ms.`,
        504,
        'UPSTREAM_TIMEOUT',
      );
    }
    throw new FaviconHashError(
      `No valid favicon image found for "${sanitized.domain}".`,
      404,
      'FAVICON_NOT_FOUND',
    );
  }

  const hash = computeShodanFaviconHash(downloaded.bytes);
  const md5 = computeFaviconMd5(downloaded.bytes);

  return {
    domain: sanitized.domain,
    faviconUrl: downloaded.finalUrl,
    hash,
    md5,
    contentType: downloaded.contentType,
    byteLength: downloaded.bytes.byteLength,
  };
}
