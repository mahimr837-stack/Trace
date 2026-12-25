import { createHash } from 'node:crypto';
import jpegPkg from 'jpeg-js';
import pngPkg from 'pngjs';
import { safeFetch, SafeFetchError } from './safeFetch';
import type { ExtractedSiteProfile } from './sherlockExtractors';
import type { DnsLookupAllFn } from './webRecon';

export const AVATAR_MAX_BYTES = 512 * 1024; // 512 KB cap
export const AVATAR_TIMEOUT_MS = 5_000;
export const DHASH_HAMMING_THRESHOLD = 6;

const AVATAR_BROWSER_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36';

interface DecodedRgbaImage {
  width: number;
  height: number;
  data: Uint8Array | Buffer;
}

const jpegDecode: (
  buf: Buffer | Uint8Array,
  opts?: { useTArray?: boolean; maxMemoryUsageInMB?: number },
) => DecodedRgbaImage =
  (jpegPkg as unknown as { decode?: typeof jpegPkg.decode }).decode ??
  (
    jpegPkg as unknown as {
      default: { decode: typeof jpegPkg.decode };
    }
  ).default.decode;

const PNGCtor: typeof pngPkg.PNG =
  (pngPkg as unknown as { PNG?: typeof pngPkg.PNG }).PNG ??
  (pngPkg as unknown as { default: { PNG: typeof pngPkg.PNG } }).default.PNG;

export interface HashedSiteAvatar {
  site: string;
  avatarUrl: string;
  sha256: string;
  dHash: string | null;
  format: 'jpeg' | 'png' | 'webp' | 'unknown';
  skipReason?: string;
}

export interface AvatarFetchFailure {
  site: string;
  avatarUrl: string;
  reason: string;
}

export interface AvatarGroup {
  hash: string;
  sites: string[];
}

function isPrivateOrUnsafeHost(hostname: string): boolean {
  const clean = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!clean) return true;
  if (
    clean === 'localhost' ||
    clean.endsWith('.localhost') ||
    clean.endsWith('.local') ||
    clean.endsWith('.internal')
  ) {
    return true;
  }

  const ipVersion = net.isIP(clean);
  if (ipVersion === 4) {
    const parts = clean.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }

  if (ipVersion === 6) {
    if (
      clean === '::1' ||
      clean === '::' ||
      clean.startsWith('fe80:') ||
      clean.startsWith('fc') ||
      clean.startsWith('fd') ||
      clean.startsWith('::ffff:127.') ||
      clean.startsWith('::ffff:10.') ||
      clean.startsWith('::ffff:192.168.')
    ) {
      return true;
    }
  }

  return false;
}

export function detectImageBufferFormat(
  buf: Buffer,
): 'png' | 'jpeg' | 'webp' | 'unknown' {
  if (
    buf.length >= 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47
  ) {
    return 'png';
  }
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return 'jpeg';
  }
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buf.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'webp';
  }
  return 'unknown';
}

export function decodeRgbaImage(
  buffer: Buffer,
  label = 'avatar',
): {
  decoded: DecodedRgbaImage | null;
  format: 'png' | 'jpeg' | 'webp' | 'unknown';
  skipReason?: string;
} {
  const format = detectImageBufferFormat(buffer);

  if (format === 'webp') {
    const reason = 'webp_undecodable';
    console.warn(
      `[avatarHash] Skipping perceptual dHash for ${label}: WebP format not supported by pure-JS jpeg-js/pngjs decoders (retaining SHA-256).`,
    );
    return { decoded: null, format, skipReason: reason };
  }

  if (format === 'png') {
    try {
      const png = PNGCtor.sync.read(buffer);
      if (png.width > 0 && png.height > 0 && png.data) {
        return {
          decoded: {
            width: png.width,
            height: png.height,
            data: png.data,
          },
          format: 'png',
        };
      }
      return { decoded: null, format: 'png', skipReason: 'empty_png' };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'png_decode_failed';
      console.warn(`[avatarHash] PNG decode failed for ${label}: ${msg}`);
      return { decoded: null, format: 'png', skipReason: 'png_decode_error' };
    }
  }

  if (format === 'jpeg') {
    try {
      const jpg = jpegDecode(buffer, {
        useTArray: true,
        maxMemoryUsageInMB: 64,
      });
      if (jpg.width > 0 && jpg.height > 0 && jpg.data) {
        return {
          decoded: {
            width: jpg.width,
            height: jpg.height,
            data: jpg.data,
          },
          format: 'jpeg',
        };
      }
      return { decoded: null, format: 'jpeg', skipReason: 'empty_jpeg' };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'jpeg_decode_failed';
      console.warn(`[avatarHash] JPEG decode failed for ${label}: ${msg}`);
      return { decoded: null, format: 'jpeg', skipReason: 'jpeg_decode_error' };
    }
  }

  return {
    decoded: null,
    format: 'unknown',
    skipReason: 'unsupported_image_format',
  };
}

/**
 * Downsamples an RGBA buffer to a 9x8 grayscale grid using box-area averaging
 * (compositing alpha over white so transparent PNGs match white-background JPEG re-encodes)
 * and computes a 64-bit horizontal difference hash (16-char lowercase hex).
 */
export function computeDHashFromRgba(
  rgba: Uint8Array | Buffer,
  width: number,
  height: number,
): string {
  const targetCols = 9;
  const targetRows = 8;
  const gray = new Float64Array(targetCols * targetRows);

  for (let gy = 0; gy < targetRows; gy += 1) {
    const yStart = Math.floor((gy * height) / targetRows);
    const yEnd = Math.max(
      yStart + 1,
      Math.min(height, Math.ceil(((gy + 1) * height) / targetRows)),
    );

    for (let gx = 0; gx < targetCols; gx += 1) {
      const xStart = Math.floor((gx * width) / targetCols);
      const xEnd = Math.max(
        xStart + 1,
        Math.min(width, Math.ceil(((gx + 1) * width) / targetCols)),
      );

      let lumSum = 0;
      let count = 0;

      for (let y = yStart; y < yEnd; y += 1) {
        const rowOffset = y * width * 4;
        for (let x = xStart; x < xEnd; x += 1) {
          const idx = rowOffset + x * 4;
          const r = rgba[idx] ?? 0;
          const g = rgba[idx + 1] ?? 0;
          const b = rgba[idx + 2] ?? 0;
          const a = (rgba[idx + 3] ?? 255) / 255;

          const compR = r * a + 255 * (1 - a);
          const compG = g * a + 255 * (1 - a);
          const compB = b * a + 255 * (1 - a);
          lumSum += 0.299 * compR + 0.587 * compG + 0.114 * compB;
          count += 1;
        }
      }

      gray[gy * targetCols + gx] = count > 0 ? lumSum / count : 0;
    }
  }

  let bits = 0n;
  for (let gy = 0; gy < targetRows; gy += 1) {
    const rowBase = gy * targetCols;
    for (let gx = 0; gx < 8; gx += 1) {
      const left = gray[rowBase + gx];
      const right = gray[rowBase + gx + 1];
      bits = (bits << 1n) | (left > right ? 1n : 0n);
    }
  }

  return bits.toString(16).padStart(16, '0');
}

export function hashAvatarBuffer(
  buffer: Buffer,
  label = 'avatar',
): {
  sha256: string;
  dHash: string | null;
  format: 'png' | 'jpeg' | 'webp' | 'unknown';
  skipReason?: string;
} {
  const sha256 = createHash('sha256').update(buffer).digest('hex');
  const { decoded, format, skipReason } = decodeRgbaImage(buffer, label);
  if (!decoded) {
    return { sha256, dHash: null, format, ...(skipReason ? { skipReason } : {}) };
  }
  const dHash = computeDHashFromRgba(decoded.data, decoded.width, decoded.height);
  return { sha256, dHash, format };
}

/**
 * Computes the Hamming distance (0..64) between two 64-bit hex hashes.
 */
export function hammingDistance64(hashA: string, hashB: string): number {
  const cleanA = hashA.trim().toLowerCase().replace(/^0x/, '');
  const cleanB = hashB.trim().toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{1,16}$/.test(cleanA) || !/^[0-9a-f]{1,16}$/.test(cleanB)) {
    return 64;
  }

  let xor = BigInt(`0x${cleanA}`) ^ BigInt(`0x${cleanB}`);
  let distance = 0;
  while (xor > 0n) {
    xor &= xor - 1n;
    distance += 1;
  }
  return distance;
}

async function readResponseWithByteCap(
  response: Response,
  maxBytes: number,
): Promise<{ ok: true; buffer: Buffer } | { ok: false; reason: string }> {
  const contentLengthHeader = response.headers.get('content-length');
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      try {
        void response.body?.cancel?.().catch(() => {});
      } catch {
        // ignore
      }
      return { ok: false, reason: 'exceeds_512kb_cap' };
    }
  }

  if (!response.body) {
    const arr = await response.arrayBuffer();
    if (arr.byteLength > maxBytes) {
      return { ok: false, reason: 'exceeds_512kb_cap' };
    }
    return { ok: true, buffer: Buffer.from(arr) };
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          return { ok: false, reason: 'exceeds_512kb_cap' };
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }

  return { ok: true, buffer: Buffer.concat(chunks) };
}

export async function fetchAndHashAvatar(params: {
  site: string;
  avatarUrl: string;
  timeoutMs?: number;
  maxBytes?: number;
  fetchImpl?: typeof fetch;
  dnsLookup?: DnsLookupAllFn;
}): Promise<
  | { ok: true; avatar: HashedSiteAvatar }
  | { ok: false; failure: AvatarFetchFailure }
> {
  const timeoutMs = params.timeoutMs ?? AVATAR_TIMEOUT_MS;
  const maxBytes = params.maxBytes ?? AVATAR_MAX_BYTES;

  let parsed: URL;
  try {
    parsed = new URL(params.avatarUrl);
  } catch {
    return {
      ok: false,
      failure: {
        site: params.site,
        avatarUrl: params.avatarUrl,
        reason: 'invalid_url',
      },
    };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      ok: false,
      failure: {
        site: params.site,
        avatarUrl: params.avatarUrl,
        reason: 'unsupported_protocol',
      },
    };
  }

  try {
    const res = await safeFetch(params.avatarUrl, {
      method: 'GET',
      headers: {
        'User-Agent': AVATAR_BROWSER_UA,
        // Request PNG/JPEG ahead of WebP so CDNs deliver pure-JS decodable formats
        Accept: 'image/png,image/jpeg,image/*;q=0.5',
      },
      timeoutMs,
      maxBytes,
      label: `Avatar Fetch (${params.site})`,
      fetchImpl: params.fetchImpl,
      dnsLookup: params.dnsLookup,
    });

    if (!res.ok) {
      try {
        void res.body?.cancel?.().catch(() => {});
      } catch {
        // ignore
      }
      return {
        ok: false,
        failure: {
          site: params.site,
          avatarUrl: params.avatarUrl,
          reason: `http_${res.status}`,
        },
      };
    }

    const buffer = Buffer.from(await res.arrayBuffer());
    if (buffer.length === 0) {
      return {
        ok: false,
        failure: {
          site: params.site,
          avatarUrl: params.avatarUrl,
          reason: 'empty_body',
        },
      };
    }

    const hashed = hashAvatarBuffer(buffer, params.site);
    if (hashed.format === 'unknown') {
      return {
        ok: false,
        failure: {
          site: params.site,
          avatarUrl: params.avatarUrl,
          reason: hashed.skipReason ?? 'unsupported_image_format',
        },
      };
    }

    return {
      ok: true,
      avatar: {
        site: params.site,
        avatarUrl: params.avatarUrl,
        sha256: hashed.sha256,
        dHash: hashed.dHash,
        format: hashed.format,
        ...(hashed.skipReason ? { skipReason: hashed.skipReason } : {}),
      },
    };
  } catch (error) {
    if (error instanceof SafeFetchError) {
      let reason = 'network_error';
      if (error.code === 'SSRF_BLOCKED') reason = 'blocked_private_host';
      else if (error.code === 'INVALID_URL') reason = 'invalid_url';
      else if (error.code === 'RESPONSE_TOO_LARGE') reason = 'exceeds_512kb_cap';
      else if (error.code === 'UPSTREAM_TIMEOUT') reason = 'timeout';
      return {
        ok: false,
        failure: {
          site: params.site,
          avatarUrl: params.avatarUrl,
          reason,
        },
      };
    }
    const isAbort = error instanceof Error && error.name === 'AbortError';
    return {
      ok: false,
      failure: {
        site: params.site,
        avatarUrl: params.avatarUrl,
        reason: isAbort ? 'timeout' : 'network_error',
      },
    };
  }
}

/**
 * Groups sites sharing either an identical SHA-256 hash or a 64-bit dHash within
 * Hamming distance <= `maxHamming` (default 6). Only groups of 2+ distinct sites are returned.
 */
export function groupSitesByAvatar(
  avatars: readonly Pick<HashedSiteAvatar, 'site' | 'sha256' | 'dHash'>[],
  maxHamming = DHASH_HAMMING_THRESHOLD,
): AvatarGroup[] {
  const n = avatars.length;
  if (n < 2) return [];

  const parent = Array.from({ length: n }, (_, i) => i);
  const find = (x: number): number => {
    let cur = x;
    while (parent[cur] !== cur) {
      parent[cur] = parent[parent[cur]];
      cur = parent[cur];
    }
    return cur;
  };
  const union = (a: number, b: number) => {
    const ra = find(a);
    const rb = find(b);
    if (ra !== rb) parent[rb] = ra;
  };

  for (let i = 0; i < n; i += 1) {
    for (let j = i + 1; j < n; j += 1) {
      const a = avatars[i];
      const b = avatars[j];
      const sameSha = Boolean(a.sha256 && b.sha256 && a.sha256 === b.sha256);
      const closeDHash = Boolean(
        a.dHash &&
          b.dHash &&
          hammingDistance64(a.dHash, b.dHash) <= maxHamming,
      );
      if (sameSha || closeDHash) {
        union(i, j);
      }
    }
  }

  const buckets = new Map<
    number,
    { hash: string; siteSet: Set<string> }
  >();

  for (let i = 0; i < n; i += 1) {
    const root = find(i);
    const entry = avatars[i];
    let bucket = buckets.get(root);
    if (!bucket) {
      bucket = {
        hash: entry.dHash ?? entry.sha256.slice(0, 16),
        siteSet: new Set<string>(),
      };
      buckets.set(root, bucket);
    } else if (!avatars[root].dHash && entry.dHash) {
      bucket.hash = entry.dHash;
    }
    bucket.siteSet.add(entry.site);
  }

  const groups: AvatarGroup[] = [];
  for (const bucket of buckets.values()) {
    if (bucket.siteSet.size >= 2) {
      groups.push({
        hash: bucket.hash,
        sites: [...bucket.siteSet].sort((a, b) => a.localeCompare(b)),
      });
    }
  }

  return groups.sort(
    (a, b) => b.sites.length - a.sites.length || a.hash.localeCompare(b.hash),
  );
}

export async function hashAvatarsForProfiles(
  profiles: readonly ExtractedSiteProfile[],
  options: {
    timeoutMs?: number;
    maxBytes?: number;
    concurrency?: number;
    maxHamming?: number;
    fetchImpl?: typeof fetch;
  } = {},
): Promise<{
  avatars: HashedSiteAvatar[];
  avatarGroups: AvatarGroup[];
  avatarFetchFailures: AvatarFetchFailure[];
}> {
  const candidates = profiles.filter(
    (p): p is ExtractedSiteProfile & { avatarUrl: string } =>
      typeof p.avatarUrl === 'string' && p.avatarUrl.trim().length > 0,
  );

  if (candidates.length === 0) {
    return { avatars: [], avatarGroups: [], avatarFetchFailures: [] };
  }

  const concurrency = Math.max(1, Math.floor(options.concurrency ?? 10));
  const avatars: HashedSiteAvatar[] = [];
  const avatarFetchFailures: AvatarFetchFailure[] = [];
  let nextIdx = 0;

  async function worker(): Promise<void> {
    while (true) {
      const idx = nextIdx++;
      if (idx >= candidates.length) break;
      const profile = candidates[idx];
      const res = await fetchAndHashAvatar({
        site: profile.site,
        avatarUrl: profile.avatarUrl,
        timeoutMs: options.timeoutMs,
        maxBytes: options.maxBytes,
        fetchImpl: options.fetchImpl,
      });
      if (res.ok) {
        avatars.push(res.avatar);
      } else {
        avatarFetchFailures.push(res.failure);
      }
    }
  }

  const workerCount = Math.min(concurrency, candidates.length);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));

  const avatarGroups = groupSitesByAvatar(
    avatars,
    options.maxHamming ?? DHASH_HAMMING_THRESHOLD,
  );

  return {
    avatars,
    avatarGroups,
    avatarFetchFailures,
  };
}
