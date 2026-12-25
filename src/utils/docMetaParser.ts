import ExifReader from 'exifreader';
import { PDFParse } from 'pdf-parse';
import Tesseract from 'tesseract.js';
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
import { safeFetch, SafeFetchError } from './safeFetch';
import type { DnsLookupAllFn } from './webRecon';

export type PdfFirstPageImageRenderer = (
  pdfBytes: Uint8Array,
) => Promise<Buffer | null>;

export type PdfPageOcrRunner = (imageBuffer: Buffer) => Promise<string>;

function extractFileNameFromContentDisposition(
  header: string | null,
): string | null {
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
 * Strips synthetic page-break markers (`-- 1 of 1 --`) emitted by `pdf-parse` v2
 * so blank/scanned pages are accurately detected as empty text.
 */
export function cleanExtractedPdfText(rawText: unknown): string {
  if (typeof rawText !== 'string') return '';
  return rawText
    .replace(/--\s*\d+\s+of\s+\d+\s*--/gi, ' ')
    .replace(/\u0000/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function readExifReaderTagText(tag: unknown): string | null {
  if (tag === null || tag === undefined) return null;
  if (typeof tag === 'string') {
    const t = tag.trim();
    return t || null;
  }
  if (typeof tag === 'number' && Number.isFinite(tag)) {
    return String(tag);
  }
  if (Array.isArray(tag)) {
    const items = tag
      .map((item) => readExifReaderTagText(item))
      .filter((v): v is string => Boolean(v));
    return items.length > 0 ? items.join(', ') : null;
  }
  if (typeof tag !== 'object') return null;

  const rec = tag as { description?: unknown; value?: unknown };
  if (typeof rec.description === 'string' && rec.description.trim()) {
    return rec.description.trim();
  }
  if (typeof rec.value === 'string' && rec.value.trim()) {
    return rec.value.trim();
  }
  if (Array.isArray(rec.value)) {
    const nested = rec.value
      .map((item) => readExifReaderTagText(item))
      .filter((v): v is string => Boolean(v));
    return nested.length > 0 ? nested.join(', ') : null;
  }
  return null;
}

function makePngChunk(type: string, data: Buffer): Buffer {
  const lengthBuf = Buffer.alloc(4);
  lengthBuf.writeUInt32BE(data.length, 0);
  const crcPlaceholder = Buffer.alloc(4);
  return Buffer.concat([
    lengthBuf,
    Buffer.from(type, 'ascii'),
    data,
    crcPlaceholder,
  ]);
}

/**
 * Wraps a raw XMP XML packet in a minimal PNG `iTXt` (`XML:com.adobe.xmp`) container
 * so `ExifReader.load` can parse arbitrary-size XMP blocks extracted from PDF streams.
 */
function wrapXmpPacketForExifReader(xmpXml: string): Buffer {
  const pngSig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdrData = Buffer.from([0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
  const itxtData = Buffer.concat([
    Buffer.from('XML:com.adobe.xmp\0\0\0\0\0', 'utf8'),
    Buffer.from(xmpXml, 'utf8'),
  ]);
  return Buffer.concat([
    pngSig,
    makePngChunk('IHDR', ihdrData),
    makePngChunk('iTXt', itxtData),
    makePngChunk('IEND', Buffer.alloc(0)),
  ]);
}

/**
 * Extracts XMP metadata blocks from a PDF buffer (and optional decompressed PDF `/Metadata` XML)
 * using `exifreader`.
 */
export function extractPdfXmpMetadataWithExifReader(
  pdfBytes: Uint8Array,
  decompressedXmpXml?: string | null,
): Record<string, string> {
  const out: Record<string, string> = {};

  const collectFromTags = (xmpGroup: unknown) => {
    if (!xmpGroup || typeof xmpGroup !== 'object') return;
    for (const [key, val] of Object.entries(
      xmpGroup as Record<string, unknown>,
    )) {
      if (key === '_raw' || key === 'about') continue;
      const text = readExifReaderTagText(val);
      if (!text || text.length > 400) continue;
      if (/[\x00-\x08\x0E-\x1F]/.test(text)) continue;
      if (!out[key]) {
        out[key] = text;
      }
    }
  };

  // 1. Direct ExifReader attempt (succeeds if hybrid/image-wrapped buffer)
  try {
    const direct = ExifReader.load(Buffer.from(pdfBytes), { expanded: true });
    collectFromTags(direct.xmp);
  } catch {
    // Expected on standard %PDF- headers; parse extracted XMP XML streams next
  }

  // 2. Collect XMP XML packets from decompressed pdfjs metadata + raw PDF stream scan
  const xmpPackets = new Set<string>();
  if (typeof decompressedXmpXml === 'string' && decompressedXmpXml.trim()) {
    xmpPackets.add(decompressedXmpXml.trim());
  }

  const rawText = Buffer.from(pdfBytes).toString('utf8');
  const xmpMatches = rawText.match(/<x:xmpmeta[\s\S]*?<\/x:xmpmeta>/gi) ?? [];
  for (const packet of xmpMatches.slice(0, 6)) {
    if (packet.trim()) {
      xmpPackets.add(packet.trim());
    }
  }
  if (xmpPackets.size === 0) {
    const rdfMatches = rawText.match(/<rdf:RDF[\s\S]*?<\/rdf:RDF>/gi) ?? [];
    for (const rdf of rdfMatches.slice(0, 4)) {
      if (rdf.trim()) {
        xmpPackets.add(
          `<x:xmpmeta xmlns:x="adobe:ns:meta/">${rdf.trim()}</x:xmpmeta>`,
        );
      }
    }
  }

  // 3. Parse each XMP block through ExifReader
  for (const packet of xmpPackets) {
    try {
      const wrapped = wrapXmpPacketForExifReader(packet);
      const parsed = ExifReader.load(wrapped, { expanded: true });
      collectFromTags(parsed.xmp);
    } catch {
      // Ignore malformed XMP fragments
    }
  }

  return out;
}

/**
 * Renders the first page of a PDF to a PNG image Buffer using `pdfjs-dist`
 * (via `pdf-parse`'s built-in `pdfjs-dist` canvas renderer).
 */
export async function renderPdfFirstPageToImageBuffer(
  pdfBytes: Uint8Array,
): Promise<Buffer | null> {
  // Primary path: direct pdfjs-dist / PDFParse getScreenshot on page 1
  const parser = new PDFParse({ data: new Uint8Array(pdfBytes) });
  try {
    const screenshot = await parser.getScreenshot({ first: 1, scale: 2 });
    const firstPage = screenshot?.pages?.[0];
    if (firstPage?.data && firstPage.data.byteLength > 0) {
      return Buffer.from(firstPage.data);
    }
  } catch {
    // Fallback to embedded page-1 image extraction if canvas screenshot fails
    try {
      const images = await parser.getImage({ first: 1 });
      const firstEmbedded = images?.pages?.[0]?.images?.[0];
      if (firstEmbedded?.data && firstEmbedded.data.byteLength > 0) {
        return Buffer.from(firstEmbedded.data);
      }
    } catch {
      return null;
    }
  } finally {
    await parser.destroy().catch(() => {});
  }
  return null;
}

/**
 * Runs `tesseract.js` OCR on a rendered PDF page image buffer with a strict timeout.
 */
export async function runTesseractOcrOnImageBuffer(
  imageBuffer: Buffer,
  timeoutMs = 25_000,
): Promise<string> {
  let timer: ReturnType<typeof setTimeout> | null = null;
  try {
    const ocrTask = (async () => {
      const result = await Tesseract.recognize(imageBuffer, 'eng');
      const raw = result?.data?.text;
      return typeof raw === 'string' ? raw.trim() : '';
    })();

    const timeoutTask = new Promise<string>((_resolve, reject) => {
      timer = setTimeout(() => {
        reject(new Error(`OCR recognition timed out after ${timeoutMs}ms.`));
      }, timeoutMs);
      timer.unref?.();
    });

    return await Promise.race([ocrTask, timeoutTask]);
  } catch {
    return '';
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Extracts PDF document metadata from an in-memory Buffer using `pdf-parse` + `exifreader` XMP,
 * and falls back to `pdfjs-dist` page-1 rendering + `tesseract.js` OCR when `pdf-parse` returns
 * empty text and empty metadata.
 */
export async function extractPdfMetadataFromBuffer(
  buffer: Buffer | Uint8Array,
  meta: {
    url: string;
    fileName?: string | null;
    maxBytes?: number;
    pageRenderer?: PdfFirstPageImageRenderer;
    ocrRunner?: PdfPageOcrRunner;
  },
): Promise<DocMetaResult> {
  const maxBytes = meta.maxBytes ?? MAX_DOC_META_BYTES;
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);

  if (bytes.byteLength === 0) {
    throw new DocMetaError(
      'Downloaded document is empty.',
      422,
      'EMPTY_DOCUMENT',
    );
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

  // Copy bytes because pdfjs-dist may transfer/detach the underlying ArrayBuffer
  const parseCopy = new Uint8Array(bytes);
  const parser = new PDFParse({ data: parseCopy });

  try {
    const infoResult = await parser.getInfo();
    const dateNode =
      typeof infoResult.getDateNode === 'function'
        ? infoResult.getDateNode()
        : null;

    const rawDecompressedXmp =
      infoResult.metadata &&
      typeof (infoResult.metadata as { getRaw?: unknown }).getRaw === 'function'
        ? (infoResult.metadata as { getRaw: () => string }).getRaw()
        : null;

    const infoDict =
      infoResult.info && typeof infoResult.info === 'object'
        ? (infoResult.info as Record<string, unknown>)
        : null;

    // Check raw pdf-parse /Info fields before XMP backfill
    const rawInfoMapped = mapPdfInfoToDocMeta({
      url: meta.url,
      fileName: meta.fileName ?? extractFileNameFromUrl(meta.url),
      fileSizeBytes: bytes.byteLength,
      pageCount: infoResult.total,
      info: infoDict,
      parsedDates: dateNode,
    });

    const hasPdfInfoMetadata = Boolean(
      rawInfoMapped.author ||
        rawInfoMapped.creator ||
        rawInfoMapped.producer ||
        rawInfoMapped.creationDate ||
        rawInfoMapped.modDate ||
        rawInfoMapped.title ||
        rawInfoMapped.subject,
    );

    let extractedPdfText = '';
    try {
      const textResult = await parser.getText({ first: 3 });
      extractedPdfText = cleanExtractedPdfText(textResult?.text);
    } catch {
      extractedPdfText = '';
    }

    // Extract embedded XMP metadata blocks via ExifReader
    const xmpMetadata = extractPdfXmpMetadataWithExifReader(
      bytes,
      rawDecompressedXmp,
    );

    let isScanned = false;
    let ocrText = '';

    // Step 1: If pdf-parse extraction returns empty text and empty metadata,
    // render page 1 via pdfjs-dist and run tesseract.js OCR fallback.
    if (!extractedPdfText && !hasPdfInfoMetadata) {
      isScanned = true;
      const renderFirstPage =
        meta.pageRenderer ?? renderPdfFirstPageToImageBuffer;
      const runOcr = meta.ocrRunner ?? runTesseractOcrOnImageBuffer;
      const firstPageImage = await renderFirstPage(bytes);
      if (firstPageImage && firstPageImage.byteLength > 0) {
        ocrText = await runOcr(firstPageImage);
      }
    }

    return mapPdfInfoToDocMeta({
      url: meta.url,
      fileName: meta.fileName ?? extractFileNameFromUrl(meta.url),
      fileSizeBytes: bytes.byteLength,
      pageCount: infoResult.total,
      info: infoDict,
      parsedDates: dateNode,
      xmpMetadata,
      isScanned,
      ocrText,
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
 * Downloads a remote PDF document (up to 10MB) and extracts its forensic metadata,
 * XMP blocks, and scanned-document OCR fallback.
 */
export async function downloadAndExtractDocMeta(params: {
  url: string;
  maxBytes?: number;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  dnsLookup?: DnsLookupAllFn;
  pageRenderer?: PdfFirstPageImageRenderer;
  ocrRunner?: PdfPageOcrRunner;
}): Promise<DocMetaResult> {
  const sanitized = sanitizeDocMetaUrl(params.url);
  if (!sanitized.valid) {
    throw new DocMetaError(sanitized.error, 400, 'INVALID_URL');
  }

  const maxBytes = params.maxBytes ?? MAX_DOC_META_BYTES;
  const timeoutMs = params.timeoutMs ?? 15_000;

  try {
    const response = await safeFetch(sanitized.url, {
      method: 'GET',
      headers: {
        'User-Agent': DOC_META_USER_AGENT,
        Accept: 'application/pdf,application/octet-stream;q=0.9,*/*;q=0.8',
      },
      timeoutMs,
      maxBytes,
      label: 'Document Download',
      fetchImpl: params.fetchImpl,
      dnsLookup: params.dnsLookup,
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

    const finalUrl = response.url || sanitized.url;
    const buffer = Buffer.from(await response.arrayBuffer());
    const fileName =
      extractFileNameFromContentDisposition(
        response.headers.get('content-disposition'),
      ) ?? extractFileNameFromUrl(finalUrl);

    return await extractPdfMetadataFromBuffer(buffer, {
      url: finalUrl,
      fileName,
      maxBytes,
      pageRenderer: params.pageRenderer,
      ocrRunner: params.ocrRunner,
    });
  } catch (error) {
    if (error instanceof DocMetaError) {
      throw error;
    }
    if (error instanceof SafeFetchError) {
      if (error.code === 'RESPONSE_TOO_LARGE') {
        throw new DocMetaError(
          `Document exceeds maximum allowed size of ${Math.round(maxBytes / (1024 * 1024))} MB.`,
          413,
          'FILE_TOO_LARGE',
        );
      }
      if (error.code === 'UPSTREAM_TIMEOUT') {
        throw new DocMetaError(
          `Document download timed out after ${timeoutMs}ms.`,
          504,
          'UPSTREAM_TIMEOUT',
        );
      }
      if (error.code === 'SSRF_BLOCKED' || error.code === 'INVALID_URL') {
        throw new DocMetaError(error.message, 400, 'BLOCKED_REDIRECT');
      }
      throw new DocMetaError(error.message, error.status, error.code);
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
  }
}
