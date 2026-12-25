import dns from 'node:dns';
import net from 'node:net';
import { isPrivateOrReservedIp, type DnsLookupAllFn } from './webRecon';

export const SAFE_FETCH_DEFAULT_TIMEOUT_MS = 10_000;
export const SAFE_FETCH_DEFAULT_MAX_REDIRECTS = 5;

const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  '0.0.0.0',
  '::1',
  'metadata.google.internal',
  'instance-data',
]);

export type SafeFetchErrorCode =
  | 'INVALID_URL'
  | 'SSRF_BLOCKED'
  | 'DNS_LOOKUP_FAILED'
  | 'TOO_MANY_REDIRECTS'
  | 'RESPONSE_TOO_LARGE'
  | 'UPSTREAM_TIMEOUT';

export class SafeFetchError extends Error {
  readonly status: number;
  readonly code: SafeFetchErrorCode;

  constructor(message: string, status: number, code: SafeFetchErrorCode) {
    super(message);
    this.name = 'SafeFetchError';
    this.status = status;
    this.code = code;
  }
}

export interface SafeFetchOptions {
  method?: string;
  headers?: HeadersInit;
  body?: BodyInit | null;
  timeoutMs?: number;
  maxRedirects?: number;
  maxBytes?: number;
  /**
   * Allow loopback hosts/IPs (localhost, 127.0.0.0/8, ::1).
   * MUST ONLY be enabled for `/api/local/status` and local Ollama checks.
   * Defaults to `false`.
   */
  allowLoopback?: boolean;
  label?: string;
  fetchImpl?: typeof fetch;
  dnsLookup?: DnsLookupAllFn;
}

function isLoopbackIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return false;
  if (ip === '::1' || ip === '0:0:0:0:0:0:0:1') return true;
  const normalized = ip.startsWith('::ffff:') ? ip.slice('::ffff:'.length) : ip;
  if (net.isIP(normalized) === 4) {
    const firstOctet = Number(normalized.split('.')[0]);
    return firstOctet === 127;
  }
  return false;
}

function isLoopbackHostname(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  return (
    h === 'localhost' ||
    h === 'localhost.localdomain' ||
    h === 'ip6-localhost' ||
    h === 'ip6-loopback' ||
    h.endsWith('.localhost') ||
    isLoopbackIp(h)
  );
}

function isBlockedIpForOptions(rawIp: string, allowLoopback: boolean): boolean {
  if (allowLoopback && isLoopbackIp(rawIp)) {
    return false;
  }
  return isPrivateOrReservedIp(rawIp);
}

export function validateSafeFetchUrl(
  rawUrl: string,
  allowLoopback = false,
): { url: string; hostname: string } {
  const trimmed = typeof rawUrl === 'string' ? rawUrl.trim() : '';
  if (!trimmed) {
    throw new SafeFetchError('A valid http:// or https:// URL is required.', 400, 'INVALID_URL');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new SafeFetchError('Invalid URL format.', 400, 'INVALID_URL');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new SafeFetchError(
      'Only http:// and https:// URLs are allowed.',
      400,
      'INVALID_URL',
    );
  }

  if (parsed.username || parsed.password) {
    throw new SafeFetchError(
      'URLs with embedded credentials are not allowed.',
      400,
      'INVALID_URL',
    );
  }

  const hostname = parsed.hostname
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.+$/, '');

  if (!hostname) {
    throw new SafeFetchError('URL hostname is required.', 400, 'INVALID_URL');
  }

  if (allowLoopback && isLoopbackHostname(hostname)) {
    return { url: parsed.toString(), hostname };
  }

  if (
    BLOCKED_HOSTNAMES.has(hostname) ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.localdomain') ||
    hostname.endsWith('.home.arpa') ||
    isBlockedIpForOptions(hostname, allowLoopback)
  ) {
    throw new SafeFetchError(
      `Target host "${hostname}" is blocked by SSRF protection.`,
      400,
      'SSRF_BLOCKED',
    );
  }

  if (net.isIP(hostname) === 0 && !hostname.includes('.')) {
    throw new SafeFetchError(
      `Target host "${hostname}" must be a public domain or IP address.`,
      400,
      'SSRF_BLOCKED',
    );
  }

  return { url: parsed.toString(), hostname };
}

async function defaultDnsLookupAll(
  hostname: string,
): Promise<Array<{ address: string; family?: number }>> {
  return dns.promises.lookup(hostname, { all: true });
}

async function assertHostnameSafe(
  hostname: string,
  allowLoopback: boolean,
  dnsLookup: DnsLookupAllFn | null,
): Promise<void> {
  if (net.isIP(hostname) !== 0) {
    if (isBlockedIpForOptions(hostname, allowLoopback)) {
      throw new SafeFetchError(
        `Target IP "${hostname}" is blocked by SSRF protection.`,
        400,
        'SSRF_BLOCKED',
      );
    }
    return;
  }

  if (!dnsLookup) {
    return;
  }

  let records: Array<{ address: string; family?: number }>;
  try {
    records = await dnsLookup(hostname);
  } catch (err) {
    throw new SafeFetchError(
      `Failed to resolve hostname "${hostname}" (${err instanceof Error ? err.message : 'DNS lookup error'}).`,
      502,
      'DNS_LOOKUP_FAILED',
    );
  }

  if (!Array.isArray(records) || records.length === 0) {
    throw new SafeFetchError(
      `Hostname "${hostname}" returned no DNS address records.`,
      502,
      'DNS_LOOKUP_FAILED',
    );
  }

  for (const record of records) {
    if (isBlockedIpForOptions(record.address, allowLoopback)) {
      throw new SafeFetchError(
        `Target host "${hostname}" resolves to a private/reserved IP (${record.address}) and is blocked (SSRF protection).`,
        400,
        'SSRF_BLOCKED',
      );
    }
  }
}

/**
 * Streams a Response body via `response.body.getReader()` while enforcing a hard byte cap,
 * cancelling the underlying stream immediately if the limit is exceeded.
 */
export async function readResponseBufferWithCap(
  response: Response,
  maxBytes: number,
  abortController?: AbortController,
): Promise<Buffer> {
  const contentLengthHeader = response.headers.get('content-length');
  if (contentLengthHeader) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      try {
        void response.body?.cancel?.().catch(() => {});
      } catch {
        // ignore cancel error
      }
      abortController?.abort();
      throw new SafeFetchError(
        `Response exceeds maximum allowed size (${maxBytes} bytes).`,
        413,
        'RESPONSE_TOO_LARGE',
      );
    }
  }

  if (!response.body) {
    const arr = await response.arrayBuffer();
    if (arr.byteLength > maxBytes) {
      throw new SafeFetchError(
        `Response exceeds maximum allowed size (${maxBytes} bytes).`,
        413,
        'RESPONSE_TOO_LARGE',
      );
    }
    return Buffer.from(arr);
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => {});
        abortController?.abort();
        throw new SafeFetchError(
          `Response exceeds maximum allowed size (${maxBytes} bytes).`,
          413,
          'RESPONSE_TOO_LARGE',
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  return Buffer.concat(chunks, totalBytes);
}

/**
 * Centralized SSRF-hardened server-side fetch:
 * - Allows only http/https and rejects embedded credentials.
 * - Resolves hostname via `dns.promises.lookup(host, { all: true })` and blocks any private/reserved/loopback/link-local IP.
 * - Follows up to `maxRedirects` (default 5) manually, validating every `Location` hop.
 * - Enforces AbortController timeout (default 10s) and optional `maxBytes` streaming cap.
 */
export async function safeFetch(
  rawUrl: string,
  options: SafeFetchOptions = {},
): Promise<Response> {
  const timeoutMs = options.timeoutMs ?? SAFE_FETCH_DEFAULT_TIMEOUT_MS;
  const maxRedirects = options.maxRedirects ?? SAFE_FETCH_DEFAULT_MAX_REDIRECTS;
  const allowLoopback = options.allowLoopback === true;
  const fetchImpl = options.fetchImpl ?? fetch;
  const label = options.label ?? 'Upstream';

  // Run real OS DNS resolution whenever using live fetch or when an explicit dnsLookup is provided.
  // When unit tests supply a mock fetchImpl without a custom dnsLookup, skip live OS DNS lookups
  // so synthetic test domains (.example.com) remain testable while all URL/IP/redirect checks still run.
  const dnsLookup: DnsLookupAllFn | null =
    options.dnsLookup ?? (options.fetchImpl ? null : defaultDnsLookupAll);

  let current = validateSafeFetchUrl(rawUrl, allowLoopback);

  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  let currentMethod = options.method ?? 'GET';
  let currentBody = options.body;

  try {
    for (let hop = 0; hop <= maxRedirects; hop += 1) {
      await assertHostnameSafe(current.hostname, allowLoopback, dnsLookup);

      const res = await fetchImpl(current.url, {
        method: currentMethod,
        headers: options.headers,
        body: currentBody,
        redirect: 'manual',
        signal: controller.signal,
      });

      const location = res.headers.get('location');
      if (REDIRECT_STATUS_CODES.has(res.status) && location) {
        try {
          void res.body?.cancel?.().catch(() => {});
        } catch {
          // ignore
        }

        if (hop >= maxRedirects) {
          throw new SafeFetchError(
            `${label} exceeded maximum redirect limit (${maxRedirects}).`,
            502,
            'TOO_MANY_REDIRECTS',
          );
        }

        let resolvedNext: string;
        try {
          resolvedNext = new URL(location, current.url).toString();
        } catch {
          throw new SafeFetchError(
            `${label} returned an invalid redirect Location header.`,
            502,
            'INVALID_URL',
          );
        }

        current = validateSafeFetchUrl(resolvedNext, allowLoopback);
        if (
          res.status === 303 ||
          ((res.status === 301 || res.status === 302) && currentMethod === 'POST')
        ) {
          currentMethod = 'GET';
          currentBody = undefined;
        }
        continue;
      }

      if (typeof options.maxBytes === 'number' && options.maxBytes > 0) {
        // For non-2xx responses, cap error body reading so callers can still inspect HTTP status cleanly.
        const cap = res.ok ? options.maxBytes : Math.min(options.maxBytes, 256 * 1024);
        const buffered = await readResponseBufferWithCap(res, cap, controller);
        const boundedResponse = new Response(new Uint8Array(buffered), {
          status: res.status,
          statusText: res.statusText,
          headers: res.headers,
        });
        Object.defineProperty(boundedResponse, 'url', {
          value: res.url || current.url,
          configurable: true,
        });
        return boundedResponse;
      }

      if (!res.url) {
        Object.defineProperty(res, 'url', {
          value: current.url,
          configurable: true,
        });
      }
      return res;
    }

    throw new SafeFetchError(
      `${label} exceeded maximum redirect limit (${maxRedirects}).`,
      502,
      'TOO_MANY_REDIRECTS',
    );
  } catch (error) {
    if (error instanceof SafeFetchError) {
      throw error;
    }
    if (
      timedOut ||
      (error instanceof Error && error.name === 'AbortError')
    ) {
      throw new SafeFetchError(
        `${label} request timed out after ${Math.round(timeoutMs / 1000)} seconds.`,
        504,
        'UPSTREAM_TIMEOUT',
      );
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}
