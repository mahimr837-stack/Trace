export type S3BucketStatus = 'PUBLIC' | 'PRIVATE';

export interface S3BucketFinding {
  bucketName: string;
  url: string;
  status: S3BucketStatus;
  httpStatus?: number;
}

export const S3_SCAN_ENDPOINT = '/api/osint/s3-scan';
export const S3_SCAN_USER_AGENT =
  'Mozilla/5.0 (compatible; Traceboard-OSINT/1.0)';
export const S3_REQUEST_TIMEOUT_MS = 2_000;

export const S3_PERMUTATION_SUFFIXES = [
  '',
  '-dev',
  '-prod',
  '-backup',
  '-assets',
  '-media',
  '-public',
  '-data',
] as const;

export const S3_CLOUD_POSTURE_PROMPT =
  "Based on these S3 bucket findings, analyze the target's cloud security posture. If multiple buckets are public, what are the potential risks (e.g., data leaks, source code exposure)? If buckets exist but are private, does the naming convention (dev, backup, assets) reveal internal infrastructure structure?";

export class S3ScanError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'S3ScanError';
    this.status = status;
    this.code = code;
  }
}

const MULTI_PART_TLDS = [
  '.co.uk',
  '.org.uk',
  '.gov.uk',
  '.ac.uk',
  '.com.au',
  '.net.au',
  '.org.au',
  '.co.jp',
  '.com.br',
  '.co.in',
  '.co.nz',
  '.com.sg',
] as const;

/**
 * Sanitizes a company name or domain into a clean lowercase alphanumeric S3
 * bucket base prefix (stripping protocols, paths, `www.`, TLDs, and non-alphanumerics).
 */
export function sanitizeS3Target(
  rawTarget: unknown,
): { valid: true; target: string } | { valid: false; error: string } {
  let cleaned =
    typeof rawTarget === 'string' ? rawTarget.trim().toLowerCase() : '';

  if (!cleaned) {
    return {
      valid: false,
      error: 'Enter a company name or domain (e.g., netflix or netflix.com).',
    };
  }

  // Strip protocol, path, query, fragment, port, and leading www.
  cleaned = cleaned.replace(/^https?:\/\//, '');
  cleaned = cleaned.split(/[/?#]/)[0] ?? '';
  cleaned = cleaned.replace(/:\d+$/, '');
  cleaned = cleaned.replace(/^\.+|\.+$/g, '');
  if (cleaned.startsWith('www.')) {
    cleaned = cleaned.slice(4);
  }

  // Strip trailing multi-part ccTLD or standard TLD (e.g., .com, .org, .io)
  let strippedTld = false;
  for (const tld of MULTI_PART_TLDS) {
    if (cleaned.endsWith(tld) && cleaned.length > tld.length) {
      cleaned = cleaned.slice(0, -tld.length);
      strippedTld = true;
      break;
    }
  }
  if (!strippedTld && cleaned.includes('.')) {
    cleaned = cleaned.replace(/\.[a-z]{2,24}$/, '');
  }

  // Strip all non-alphanumeric characters
  cleaned = cleaned.replace(/[^a-z0-9]/g, '');

  if (cleaned.length < 3) {
    return {
      valid: false,
      error: 'Target must contain at least 3 alphanumeric characters after sanitization.',
    };
  }

  if (cleaned.length > 50) {
    cleaned = cleaned.slice(0, 50);
  }

  return { valid: true, target: cleaned };
}

/**
 * Generates common AWS S3 bucket naming permutations from a sanitized target base.
 */
export function generateS3BucketPermutations(sanitizedTarget: string): string[] {
  const base = sanitizedTarget.trim().toLowerCase().replace(/[^a-z0-9]/g, '');
  if (!base) return [];

  return S3_PERMUTATION_SUFFIXES.map((suffix) => `${base}${suffix}`).filter(
    (name) => name.length >= 3 && name.length <= 63,
  );
}

export function buildS3BucketUrl(bucketName: string): string {
  return `https://${bucketName}.s3.amazonaws.com/`;
}

/**
 * Maps an S3 HTTP status code to `PUBLIC` (200), `PRIVATE` (403), or `null` (404 / other).
 */
export function evaluateS3HttpStatus(statusCode: number): S3BucketStatus | null {
  if (statusCode === 200) return 'PUBLIC';
  if (statusCode === 403) return 'PRIVATE';
  return null;
}

async function probeSingleS3Bucket(params: {
  bucketName: string;
  timeoutMs: number;
  fetchFn: typeof fetch;
}): Promise<S3BucketFinding | null> {
  const url = buildS3BucketUrl(params.bucketName);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), params.timeoutMs);

  try {
    const response = await params.fetchFn(url, {
      method: 'HEAD',
      redirect: 'manual',
      headers: {
        'User-Agent': S3_SCAN_USER_AGENT,
      },
      signal: controller.signal,
    });

    if (response.body) {
      void response.body.cancel().catch(() => {});
    }

    const status = evaluateS3HttpStatus(response.status);
    if (!status) return null;

    return {
      bucketName: params.bucketName,
      url,
      status,
      httpStatus: response.status,
    };
  } catch {
    // Gracefully ignore timeouts and connection errors on individual permutations
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Checks common S3 bucket permutations via HEAD requests with a strict 2000ms
 * timeout per request and returns all discovered PUBLIC or PRIVATE buckets.
 */
export async function runS3BucketScan(params: {
  target: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<{ sanitizedTarget: string; buckets: S3BucketFinding[] }> {
  const sanitized = sanitizeS3Target(params.target);
  if (!sanitized.valid) {
    throw new S3ScanError(sanitized.error, 400, 'INVALID_TARGET');
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const timeoutMs = params.timeoutMs ?? S3_REQUEST_TIMEOUT_MS;
  const permutations = generateS3BucketPermutations(sanitized.target);

  const probeResults = await Promise.all(
    permutations.map((bucketName) =>
      probeSingleS3Bucket({ bucketName, timeoutMs, fetchFn }),
    ),
  );

  const buckets = probeResults
    .filter((item): item is S3BucketFinding => item !== null)
    .sort((a, b) => {
      if (a.status === b.status) {
        return a.bucketName.localeCompare(b.bucketName);
      }
      return a.status === 'PUBLIC' ? -1 : 1;
    });

  return {
    sanitizedTarget: sanitized.target,
    buckets,
  };
}

/**
 * Builds the LLM cloud security posture synthesis prompt from S3 findings.
 */
export function buildS3PosturePrompt(params: {
  target: string;
  buckets: S3BucketFinding[];
}): string {
  const publicCount = params.buckets.filter((b) => b.status === 'PUBLIC').length;
  const privateCount = params.buckets.filter((b) => b.status === 'PRIVATE').length;

  const lines = [
    S3_CLOUD_POSTURE_PROMPT,
    '',
    'AWS S3 Bucket Enumeration Summary:',
    `- Sanitized Target: ${params.target}`,
    `- Total Buckets Found: ${params.buckets.length} (PUBLIC: ${publicCount}, PRIVATE: ${privateCount})`,
  ];

  if (params.buckets.length > 0) {
    lines.push('- Discovered Buckets:');
    for (const bucket of params.buckets) {
      lines.push(
        `  - ${bucket.bucketName} [${bucket.status}${bucket.httpStatus ? ` / HTTP ${bucket.httpStatus}` : ''}] (${bucket.url})`,
      );
    }
  } else {
    lines.push('- Discovered Buckets: None matched common naming permutations.');
  }

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/s3-scan`.
 */
export async function runBackendS3Scan(params: {
  target: string;
  fetchImpl?: typeof fetch;
}): Promise<S3BucketFinding[]> {
  const sanitized = sanitizeS3Target(params.target);
  if (!sanitized.valid) {
    throw new Error(sanitized.error);
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const response = await fetchFn(S3_SCAN_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target: sanitized.target }),
  });

  const payload = (await response.json().catch(() => null)) as
    | S3BucketFinding[]
    | { error?: string }
    | null;

  if (!response.ok) {
    const message =
      payload && !Array.isArray(payload) && typeof payload.error === 'string'
        ? payload.error
        : `S3 bucket scan failed (HTTP ${response.status}).`;
    throw new Error(message);
  }

  if (!Array.isArray(payload)) {
    return [];
  }

  return payload.filter(
    (item): item is S3BucketFinding =>
      Boolean(item) &&
      typeof item === 'object' &&
      typeof item.bucketName === 'string' &&
      typeof item.url === 'string' &&
      (item.status === 'PUBLIC' || item.status === 'PRIVATE'),
  );
}
