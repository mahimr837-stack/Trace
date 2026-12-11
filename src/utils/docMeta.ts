export interface DocMetaResult {
  url: string;
  fileName: string | null;
  fileSizeBytes: number;
  pageCount: number | null;
  author: string | null;
  creator: string | null;
  producer: string | null;
  creationDate: string | null;
  modDate: string | null;
  title: string | null;
  subject: string | null;
  rawCreationDate?: string | null;
  rawModDate?: string | null;
}

export const DOC_META_ENDPOINT = '/api/osint/doc-meta';
export const MAX_DOC_META_BYTES = 10 * 1024 * 1024; // 10 MB
export const DOC_META_USER_AGENT =
  'Mozilla/5.0 (compatible; Traceboard-OSINT/1.0)';

export const DOC_OPSEC_ANALYSIS_PROMPT =
  "Based on this document's metadata, analyze the OPSEC failures of the creator. Does the author field reveal a real name or internal username? Does the software/creator field indicate an outdated or specific internal corporate environment? Does the creation date align with the suspected timeline of the document?";

export class DocMetaError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'DocMetaError';
    this.status = status;
    this.code = code;
  }
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  '0.0.0.0',
  '::1',
  'metadata.google.internal',
]);

function isPrivateIpHost(host: string): boolean {
  const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const a = Number(ipv4Match[1]);
    const b = Number(ipv4Match[2]);
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    ) {
      return true;
    }
    return false;
  }

  const lower = host.toLowerCase();
  if (
    lower === '::1' ||
    lower === '::' ||
    lower.startsWith('fe80:') ||
    lower.startsWith('fc') ||
    lower.startsWith('fd') ||
    lower.startsWith('::ffff:127.') ||
    lower.startsWith('::ffff:10.') ||
    lower.startsWith('::ffff:192.168.') ||
    lower.startsWith('::ffff:169.254.')
  ) {
    return true;
  }

  return false;
}

export function sanitizeDocMetaUrl(
  rawUrl: unknown,
): { valid: true; url: string } | { valid: false; error: string } {
  const trimmed = typeof rawUrl === 'string' ? rawUrl.trim() : '';
  if (!trimmed) {
    return {
      valid: false,
      error: 'Enter a public document URL (e.g., https://example.com/report.pdf).',
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      valid: false,
      error: 'Enter a valid http:// or https:// URL pointing to a document.',
    };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      valid: false,
      error: 'Only http:// and https:// document URLs are supported.',
    };
  }

  if (parsed.username || parsed.password) {
    return {
      valid: false,
      error: 'Document URLs with embedded credentials are not allowed.',
    };
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    !host ||
    BLOCKED_HOSTNAMES.has(host) ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    isPrivateIpHost(host)
  ) {
    return {
      valid: false,
      error: 'Private, loopback, and local network URLs are blocked.',
    };
  }

  return { valid: true, url: parsed.toString() };
}

export function extractFileNameFromUrl(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    const segments = parsed.pathname.split('/').filter(Boolean);
    const last = segments[segments.length - 1];
    if (!last) return null;
    try {
      return decodeURIComponent(last);
    } catch {
      return last;
    }
  } catch {
    return null;
  }
}

/**
 * Checks for the `%PDF-` magic header within the first 1024 bytes.
 */
export function isPdfMagicHeader(bytes: Uint8Array): boolean {
  if (bytes.length < 5) return false;
  const searchLimit = Math.min(bytes.length - 5, 1024);
  for (let i = 0; i <= searchLimit; i++) {
    if (
      bytes[i] === 0x25 && // %
      bytes[i + 1] === 0x50 && // P
      bytes[i + 2] === 0x44 && // D
      bytes[i + 3] === 0x46 && // F
      bytes[i + 4] === 0x2d // -
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Parses PDF date strings (`D:YYYYMMDDHHmmSS[+-]HH'mm'` or `Z`) or ISO strings
 * into an ISO-8601 UTC timestamp string.
 */
export function parsePdfDateString(rawDate: unknown): string | null {
  if (rawDate instanceof Date) {
    return Number.isNaN(rawDate.getTime()) ? null : rawDate.toISOString();
  }
  if (typeof rawDate !== 'string') return null;
  const trimmed = rawDate.trim();
  if (!trimmed) return null;

  // PDF date format: D:YYYYMMDDHHmmSSOHH'mm'
  const pdfMatch = trimmed.match(
    /^(?:D:)?(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?(?:([Zz])|([+-])(\d{2})'?(\d{2})?'?)?$/,
  );
  if (pdfMatch) {
    const year = Number(pdfMatch[1]);
    const month = Number(pdfMatch[2] ?? '01');
    const day = Number(pdfMatch[3] ?? '01');
    const hour = Number(pdfMatch[4] ?? '00');
    const minute = Number(pdfMatch[5] ?? '00');
    const second = Number(pdfMatch[6] ?? '00');

    let offsetMinutes = 0;
    if (pdfMatch[8] && pdfMatch[9]) {
      const sign = pdfMatch[8] === '-' ? -1 : 1;
      const offH = Number(pdfMatch[9]);
      const offM = Number(pdfMatch[10] ?? '00');
      offsetMinutes = sign * (offH * 60 + offM);
    }

    const utcMs =
      Date.UTC(year, month - 1, day, hour, minute, second) -
      offsetMinutes * 60_000;
    const date = new Date(utcMs);
    if (!Number.isNaN(date.getTime())) {
      return date.toISOString();
    }
  }

  const parsed = new Date(trimmed);
  if (!Number.isNaN(parsed.getTime())) {
    return parsed.toISOString();
  }

  return trimmed;
}

export function formatDocDate(isoOrRaw: string | null | undefined): string {
  if (!isoOrRaw) return 'Unknown';
  const parsed = new Date(isoOrRaw);
  if (Number.isNaN(parsed.getTime())) return isoOrRaw;
  return `${parsed.toISOString().slice(0, 10)} ${parsed.toISOString().slice(11, 16)} UTC`;
}

export function formatFileSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function cleanMetaField(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const cleaned = value.replace(/\u0000/g, '').trim();
  return cleaned.length > 0 ? cleaned : null;
}

/**
 * Normalizes a `pdf-parse` info dictionary into a structured `DocMetaResult`.
 */
export function mapPdfInfoToDocMeta(params: {
  url: string;
  fileName?: string | null;
  fileSizeBytes: number;
  pageCount?: number | null;
  info?: Record<string, unknown> | null;
  parsedDates?: { CreationDate?: Date | null; ModDate?: Date | null } | null;
}): DocMetaResult {
  const info = params.info ?? {};
  const rawCreationDate = cleanMetaField(info.CreationDate);
  const rawModDate = cleanMetaField(info.ModDate);

  const creationDate =
    parsePdfDateString(params.parsedDates?.CreationDate) ??
    parsePdfDateString(rawCreationDate);
  const modDate =
    parsePdfDateString(params.parsedDates?.ModDate) ??
    parsePdfDateString(rawModDate);

  return {
    url: params.url,
    fileName: params.fileName ?? extractFileNameFromUrl(params.url),
    fileSizeBytes: params.fileSizeBytes,
    pageCount:
      typeof params.pageCount === 'number' && Number.isFinite(params.pageCount)
        ? params.pageCount
        : null,
    author: cleanMetaField(info.Author),
    creator: cleanMetaField(info.Creator),
    producer: cleanMetaField(info.Producer),
    creationDate,
    modDate,
    title: cleanMetaField(info.Title),
    subject: cleanMetaField(info.Subject),
    rawCreationDate,
    rawModDate,
  };
}

/**
 * Selects the best document URL from a list of web search result URLs,
 * preferring direct `.pdf` links when present.
 */
export function pickDocumentUrlFromSearchResults(
  urls: string[],
): string | null {
  const cleaned = urls.map((u) => u.trim()).filter(Boolean);
  if (cleaned.length === 0) return null;
  const pdfMatch = cleaned.find((u) => /\.pdf(?:[?#]|$)/i.test(u));
  return pdfMatch ?? cleaned[0] ?? null;
}

/**
 * Builds the LLM OPSEC failure synthesis prompt from extracted document metadata.
 */
export function buildDocOpsecPrompt(result: DocMetaResult): string {
  const creatorProducer =
    [result.creator, result.producer].filter(Boolean).join(' / ') || 'Unknown';

  const lines = [
    DOC_OPSEC_ANALYSIS_PROMPT,
    '',
    'Extracted Document Metadata:',
    `- Source URL: ${result.url}`,
    `- File Name: ${result.fileName ?? 'Unknown'}`,
    `- File Size: ${formatFileSize(result.fileSizeBytes)}`,
    `- Pages: ${result.pageCount ?? 'Unknown'}`,
    `- Title: ${result.title ?? 'None'}`,
    `- Subject: ${result.subject ?? 'None'}`,
    `- Author: ${result.author ?? 'Not present'}`,
    `- Creator: ${result.creator ?? 'Not present'}`,
    `- Producer: ${result.producer ?? 'Not present'}`,
    `- Creator / Producer: ${creatorProducer}`,
    `- Created Date: ${formatDocDate(result.creationDate)}${result.rawCreationDate ? ` (raw: ${result.rawCreationDate})` : ''}`,
    `- Modified Date: ${formatDocDate(result.modDate)}${result.rawModDate ? ` (raw: ${result.rawModDate})` : ''}`,
  ];

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/doc-meta`.
 */
export async function runBackendDocMeta(params: {
  url: string;
  fetchImpl?: typeof fetch;
}): Promise<DocMetaResult> {
  const sanitized = sanitizeDocMetaUrl(params.url);
  if (!sanitized.valid) {
    throw new Error(sanitized.error);
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const response = await fetchFn(DOC_META_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: sanitized.url }),
  });

  const payload = (await response.json().catch(() => null)) as
    | DocMetaResult
    | { error?: string }
    | null;

  if (!response.ok) {
    const message =
      payload && 'error' in payload && typeof payload.error === 'string'
        ? payload.error
        : `Document metadata extraction failed (HTTP ${response.status}).`;
    throw new Error(message);
  }

  if (!payload || typeof payload !== 'object' || !('url' in payload)) {
    throw new Error('Server returned an invalid document metadata response.');
  }

  return payload as DocMetaResult;
}
