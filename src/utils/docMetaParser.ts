import { PDFParse } from 'pdf-parse';
import {
  DOC_META_USER_AGENT,
  DocMetaError,
  extractFileNameFromUrl,
  isPdfMagicHeader,
  mapPdfInfoToDocMeta,
  MAX_DOC_META_BYTES,
  sanitizeDocMetaUrl,
  type DocMetaResult,
} from './docMeta';

function extractFileNameFromContentDisposition(header: string | null): string | null {
  if (!header) return null;
  const utf8Match = header.match(/filename\*\s*=\s*UTF-8''([^;]+)/i);
  if (utf8Match?.[1]) {
    try {
      return decodeURIComponent(utf8Match[1].trim().replace(/^"|"$/g, ''));
    } catch {
      return utf8Match[1].trim().replace(/^"|"$/g, '');
    }
  }
  const plainMatch = header.match(/filename\s*=\s*(?:"([^"]+)"|([^;\s]+))/i);
  const raw = plainMatch?.[1] ?? plainMatch?.[2] ?? '';
  return raw.trim() || null;
}

async function readResponseWithSizeLimit(
  response: Response,
  maxBytes: number,
): Promise<Buffer> {
  const contentLengthHeader = response.headers.get('content-length');
  if (contentLengthHeader) {
    const declaredSize = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declaredSize) && declaredSize > maxBytes) {
      throw new DocMetaError(
        `Document exceeds maximum allowed size of ${Math.round(maxBytes / (1024 * 1024))} MB.`,
        413,
        'FILE_TOO_LARGE',
      );
    }
  }

  if (!response.body) {
    const arr = await response.arrayBuffer();
    if (arr.byteLength > maxBytes) {
      throw new DocMetaError(
        `Document exceeds maximum allowed size of ${Math.round(maxBytes / (1024 * 1024))} MB.`,
        413,
        'FILE_TOO_LARGE',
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
        throw new DocMetaError(
          `Document exceeds maximum allowed size of ${Math.round(maxBytes / (1024 * 1024))} MB.`,
          413,
          'FILE_TOO_LARGE',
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
 * Extracts PDF document metadata from an in-memory Buffer using `pdf-parse`.
 */
export async function extractPdfMetadataFromBuffer(
  buffer: Buffer | Uint8Array,
  meta: { url: string; fileName?: string | null; maxBytes?: number },
): Promise<DocMetaResult> {
  const maxBytes = meta.maxBytes ?? MAX_DOC_META_BYTES;
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);

  if (bytes.byteLength === 0) {
    throw new DocMetaError('Downloaded document is empty.', 422, 'EMPTY_DOCUMENT');
  }

  if (bytes.byteLength > maxBytes) {
    throw new DocMetaError(
      `Document exceeds maximum allowed size of ${Math.round(maxBytes / (1024 * 1024))} MB.`,
      413,
      'FILE_TOO_LARGE',
    );
  }

  if (!isPdfMagicHeader(bytes)) {
    throw new DocMetaError(
      'URL did not return a valid PDF document (missing %PDF- header).',
      415,
      'UNSUPPORTED_FILE_TYPE',
    );
  }

  const parser = new PDFParse({ data: bytes });
  try {
    const infoResult = await parser.getInfo();
    const dateNode =
      typeof infoResult.getDateNode === 'function'
        ? infoResult.getDateNode()
        : null;

    return mapPdfInfoToDocMeta({
      url: meta.url,
      fileName: meta.fileName ?? extractFileNameFromUrl(meta.url),
      fileSizeBytes: bytes.byteLength,
      pageCount: infoResult.total,
      info:
        infoResult.info && typeof infoResult.info === 'object'
          ? (infoResult.info as Record<string, unknown>)
          : null,
      parsedDates: dateNode,
    });
  } catch (error) {
    if (error instanceof DocMetaError) {
      throw error;
    }
    const name = error instanceof Error ? error.name : '';
    if (name === 'PasswordException') {
      throw new DocMetaError(
        'PDF document is password-protected and cannot be parsed.',
        422,
        'PDF_PASSWORD_PROTECTED',
      );
    }
    throw new DocMetaError(
      error instanceof Error
        ? `Failed to parse PDF metadata: ${error.message}`
        : 'Failed to parse PDF metadata.',
      422,
      'PDF_PARSE_FAILED',
    );
  } finally {
    await parser.destroy().catch(() => {});
  }
}

/**
 * Downloads a remote PDF document (up to 10MB) and extracts its forensic metadata.
 */
export async function downloadAndExtractDocMeta(params: {
  url: string;
  maxBytes?: number;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<DocMetaResult> {
  const sanitized = sanitizeDocMetaUrl(params.url);
  if (!sanitized.valid) {
    throw new DocMetaError(sanitized.error, 400, 'INVALID_URL');
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const maxBytes = params.maxBytes ?? MAX_DOC_META_BYTES;
  const timeoutMs = params.timeoutMs ?? 15_000;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetchFn(sanitized.url, {
      method: 'GET',
      headers: {
        'User-Agent': DOC_META_USER_AGENT,
        Accept: 'application/pdf,application/octet-stream;q=0.9,*/*;q=0.8',
      },
      redirect: 'follow',
      signal: controller.signal,
    });

    if (response.status === 404) {
      throw new DocMetaError(
        'Document not found at the provided URL (HTTP 404).',
        404,
        'DOCUMENT_NOT_FOUND',
      );
    }

    if (!response.ok) {
      throw new DocMetaError(
        `Failed to download document (HTTP ${response.status}).`,
        response.status >= 500 ? 502 : response.status,
        'UPSTREAM_ERROR',
      );
    }

    // Re-validate final URL after redirects if available
    const finalUrl = response.url || sanitized.url;
    const finalCheck = sanitizeDocMetaUrl(finalUrl);
    if (!finalCheck.valid) {
      throw new DocMetaError(finalCheck.error, 400, 'BLOCKED_REDIRECT');
    }

    const buffer = await readResponseWithSizeLimit(response, maxBytes);
    const fileName =
      extractFileNameFromContentDisposition(
        response.headers.get('content-disposition'),
      ) ?? extractFileNameFromUrl(finalCheck.url);

    return await extractPdfMetadataFromBuffer(buffer, {
      url: finalCheck.url,
      fileName,
      maxBytes,
    });
  } catch (error) {
    if (error instanceof DocMetaError) {
      throw error;
    }
    if (error instanceof Error && error.name === 'AbortError') {
      throw new DocMetaError(
        `Document download timed out after ${timeoutMs}ms.`,
        504,
        'UPSTREAM_TIMEOUT',
      );
    }
    throw new DocMetaError(
      error instanceof Error
        ? error.message
        : 'Failed to download and inspect document.',
      502,
      'UPSTREAM_FETCH_FAILED',
    );
  } finally {
    clearTimeout(timer);
  }
}
