import { fileTypeFromBuffer } from 'file-type';

export type ReverseSearchEngine = 'google-lens' | 'yandex' | 'tineye';
export type ReverseImageEngineId = 'google-lens' | 'yandex' | 'bing' | 'tineye';

export interface ReverseSearchEngineMeta {
  id: ReverseSearchEngine;
  name: string;
  buttonLabel: string;
  homepageUrl: string;
  buildUrlSearch: (publicImageUrl: string) => string;
}

export interface ReverseImageEngineMeta {
  id: ReverseImageEngineId;
  name: string;
  homepageUrl: string;
  buildUrlSearch: (publicImageUrl: string) => string;
}

export const REVERSE_SEARCH_ENGINES: readonly ReverseSearchEngineMeta[] = [
  {
    id: 'google-lens',
    name: 'Google Lens',
    buttonLabel: 'Search on Google Lens',
    homepageUrl: 'https://lens.google.com/',
    buildUrlSearch: (publicImageUrl) =>
      `https://lens.google.com/uploadbyurl?url=${encodeURIComponent(publicImageUrl)}`,
  },
  {
    id: 'yandex',
    name: 'Yandex',
    buttonLabel: 'Search on Yandex',
    homepageUrl: 'https://yandex.com/images/',
    buildUrlSearch: (publicImageUrl) =>
      `https://yandex.com/images/search?rpt=imageview&url=${encodeURIComponent(publicImageUrl)}`,
  },
  {
    id: 'tineye',
    name: 'TinEye',
    buttonLabel: 'Search on TinEye',
    homepageUrl: 'https://tineye.com/',
    buildUrlSearch: (publicImageUrl) =>
      `https://tineye.com/search?url=${encodeURIComponent(publicImageUrl)}`,
  },
] as const;

export const REVERSE_IMAGE_ENGINES: readonly ReverseImageEngineMeta[] = [
  {
    id: 'google-lens',
    name: 'Google Lens',
    homepageUrl: 'https://lens.google.com/',
    buildUrlSearch: (publicImageUrl) =>
      `https://lens.google.com/uploadbyurl?url=${encodeURIComponent(publicImageUrl)}`,
  },
  {
    id: 'yandex',
    name: 'Yandex',
    homepageUrl: 'https://yandex.com/images/',
    buildUrlSearch: (publicImageUrl) =>
      `https://yandex.com/images/search?rpt=imageview&url=${encodeURIComponent(publicImageUrl)}`,
  },
  {
    id: 'bing',
    name: 'Bing',
    homepageUrl: 'https://www.bing.com/visualsearch',
    buildUrlSearch: (publicImageUrl) =>
      `https://www.bing.com/images/search?view=detailv2&iss=sbi&form=SBIVSP&q=imgurl:${encodeURIComponent(publicImageUrl)}`,
  },
  {
    id: 'tineye',
    name: 'TinEye',
    homepageUrl: 'https://tineye.com/',
    buildUrlSearch: (publicImageUrl) =>
      `https://tineye.com/search?url=${encodeURIComponent(publicImageUrl)}`,
  },
] as const;

export interface ImageTypeInspection {
  valid: boolean;
  ext: string | null;
  mime: string | null;
}

/**
 * Checks whether a `file-type` detection result corresponds to an image MIME type.
 */
export function isValidImageFileType(
  result: { ext: string; mime: string } | null | undefined,
): boolean {
  return Boolean(result && result.mime.toLowerCase().startsWith('image/'));
}

/**
 * Inspects binary image bytes using `file-type` magic-number detection.
 */
export async function inspectImageBufferWithFileType(
  buffer: ArrayBuffer | Uint8Array,
): Promise<ImageTypeInspection> {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  const detected = await fileTypeFromBuffer(bytes);
  if (!isValidImageFileType(detected)) {
    return {
      valid: false,
      ext: detected?.ext ?? null,
      mime: detected?.mime ?? null,
    };
  }
  return {
    valid: true,
    ext: detected!.ext,
    mime: detected!.mime,
  };
}

/**
 * Returns true only when `url` is a publicly reachable HTTP(S) image URL that
 * external reverse search engines can fetch directly (rejecting data:, blob:, relative, and localhost URLs).
 */
export function isPublicHttpImageUrl(url: string | null | undefined): boolean {
  if (!url || typeof url !== 'string') return false;
  const trimmed = url.trim();
  if (!trimmed) return false;
  if (
    trimmed.startsWith('data:') ||
    trimmed.startsWith('blob:') ||
    trimmed.startsWith('/')
  ) {
    return false;
  }

  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false;
    }
    const host = parsed.hostname.toLowerCase();
    if (
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '0.0.0.0' ||
      host === '::1' ||
      host === '[::1]' ||
      host.endsWith('.local')
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export interface ReverseSearchLaunchPlan {
  engine: ReverseSearchEngine;
  engineName: string;
  mode: 'direct-url' | 'clipboard-homepage';
  targetUrl: string;
}

/**
 * Determines whether to pass the image URL directly to the reverse search engine
 * or copy the image to the clipboard and open the engine homepage (when URL upload is blocked).
 */
export function resolveReverseSearchAction(
  engineId: ReverseSearchEngine,
  sourceImageUrl: string,
): ReverseSearchLaunchPlan {
  const engine = REVERSE_SEARCH_ENGINES.find((item) => item.id === engineId);
  if (!engine) {
    throw new Error(`Unsupported reverse search engine: ${engineId}`);
  }

  if (isPublicHttpImageUrl(sourceImageUrl)) {
    return {
      engine: engine.id,
      engineName: engine.name,
      mode: 'direct-url',
      targetUrl: engine.buildUrlSearch(sourceImageUrl.trim()),
    };
  }

  return {
    engine: engine.id,
    engineName: engine.name,
    mode: 'clipboard-homepage',
    targetUrl: engine.homepageUrl,
  };
}

export interface ReverseImageSearchResult {
  engine: ReverseImageEngineId;
  engineName: string;
  url: string;
  title: string;
  domain: string;
  kind: 'match' | 'deep-link';
}

export function normalizeReverseImageEngineId(
  raw: string,
): ReverseImageEngineId | null {
  const clean = raw.trim().toLowerCase();
  if (
    clean === 'google-lens' ||
    clean === 'google_lens' ||
    clean === 'google' ||
    clean === 'lens'
  ) {
    return 'google-lens';
  }
  if (clean === 'yandex') return 'yandex';
  if (clean === 'bing' || clean === 'bing-visual') return 'bing';
  if (clean === 'tineye') return 'tineye';
  return null;
}

export function getReverseImageEngineMeta(
  engineId: ReverseImageEngineId,
): ReverseImageEngineMeta {
  return (
    REVERSE_IMAGE_ENGINES.find((e) => e.id === engineId) ??
    REVERSE_IMAGE_ENGINES[0]
  );
}

export function extractDomainFromUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    return parsed.hostname.replace(/^www\./i, '');
  } catch {
    return rawUrl;
  }
}

/**
 * Constructs a reverse image deep link for the given engine (or homepage fallback for local/base64 images).
 */
export function buildReverseImageDeepLink(
  engineId: ReverseImageEngineId,
  imageUrl?: string | null,
): ReverseImageSearchResult {
  const meta = getReverseImageEngineMeta(engineId);
  const hasPublicUrl = isPublicHttpImageUrl(imageUrl);
  const targetUrl = hasPublicUrl
    ? meta.buildUrlSearch(imageUrl!.trim())
    : meta.homepageUrl;

  return {
    engine: meta.id,
    engineName: meta.name,
    url: targetUrl,
    title: hasPublicUrl
      ? `Open ${meta.name} visual search results`
      : `Open ${meta.name} (upload local image)`,
    domain: extractDomainFromUrl(targetUrl),
    kind: 'deep-link',
  };
}

const IGNORED_SCRAPE_HOST_RE =
  /(?:^|\.)(?:google\.com|gstatic\.com|googleapis\.com|googleusercontent\.com|yandex\.com|yandex\.ru|yastatic\.net|bing\.com|microsoft\.com|live\.com|msn\.com|tineye\.com|w3\.org|schema\.org|cloudflare\.com)$/i;

function decodeHtmlEntities(text: string): string {
  return text
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Attempts to extract third-party result links from a reverse search engine's HTML response.
 * Returns an empty array when the engine serves a JS shell, CAPTCHA, or blocks scraping.
 */
export function parseScrapedReverseSearchHtml(
  engineId: ReverseImageEngineId,
  html: string,
  maxItems = 5,
): ReverseImageSearchResult[] {
  if (!html || typeof html !== 'string') return [];
  const meta = getReverseImageEngineMeta(engineId);
  const results: ReverseImageSearchResult[] = [];
  const seenUrls = new Set<string>();

  const anchorRegex =
    /<a\b[^>]*href=["'](https?:\/\/[^"'#\s]+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let match: RegExpExecArray | null;

  while ((match = anchorRegex.exec(html)) !== null) {
    const rawHref = decodeHtmlEntities(match[1]);
    if (!isPublicHttpImageUrl(rawHref)) continue;

    let parsed: URL;
    try {
      parsed = new URL(rawHref);
    } catch {
      continue;
    }

    if (IGNORED_SCRAPE_HOST_RE.test(parsed.hostname)) continue;
    if (/\.(?:css|js|ico|svg|woff2?|ttf|eot)(?:\?|$)/i.test(parsed.pathname)) {
      continue;
    }

    const cleanUrl = parsed.toString();
    if (seenUrls.has(cleanUrl)) continue;

    const rawInnerText = match[2].replace(/<[^>]+>/g, ' ');
    const cleanTitle = decodeHtmlEntities(rawInnerText);
    const domain = parsed.hostname.replace(/^www\./i, '');

    seenUrls.add(cleanUrl);
    results.push({
      engine: meta.id,
      engineName: meta.name,
      url: cleanUrl,
      title:
        cleanTitle.length >= 3 && cleanTitle.length <= 160
          ? cleanTitle
          : domain,
      domain,
      kind: 'match',
    });

    if (results.length >= maxItems) break;
  }

  return results;
}

/**
 * Builds the LLM synthesis prompt analyzing top reverse image search results.
 */
export function buildReverseSearchSynthesisPrompt(
  results: ReverseImageSearchResult[],
  imageTitle?: string,
): string {
  const topResults = results.slice(0, 10);
  const lines: string[] = [
    'Based on these reverse image search results, what is the likely context, origin, or spread of this image? Identify any key domains or entities.',
  ];

  if (imageTitle?.trim()) {
    lines.push('', `Evidence Frame Title: ${imageTitle.trim()}`);
  }

  lines.push('', 'Reverse Image Search Results:');
  topResults.forEach((item, index) => {
    lines.push(
      `${index + 1}. [${item.engineName}] ${item.title} (${item.domain}) — ${item.url} (${item.kind === 'match' ? 'matched page' : 'engine deep link'})`,
    );
  });

  lines.push(
    '',
    'Provide a concise, objective synthesis covering:',
    '1. Likely Origin & Context',
    '2. Key Domains & Entities Identified',
    '3. Spread / Verification Next Steps',
  );

  return lines.join('\n');
}

/**
 * Calls the backend `POST /api/osint/reverse-image` endpoint to run reverse image search across selected engines.
 */
export async function runBackendReverseImageSearch(params: {
  imageUrl?: string | null;
  base64?: string | null;
  engines: ReverseImageEngineId[];
  fetchImpl?: typeof fetch;
}): Promise<{ results: ReverseImageSearchResult[]; isPublicUrl: boolean }> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 25_000);

  let res: Response;
  try {
    res = await fetchFn('/api/osint/reverse-image', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        imageUrl: params.imageUrl ?? '',
        ...(params.base64 ? { base64: params.base64 } : {}),
        engines: params.engines,
      }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    if (isAbort) {
      throw new Error('Reverse image search timed out after 25s.');
    }
    throw new Error(
      error instanceof Error
        ? `Network error running reverse image search: ${error.message}`
        : 'Network error running reverse image search.',
    );
  } finally {
    clearTimeout(timer);
  }

  const rawText = await res.text().catch(() => '');
  let json: {
    results?: unknown;
    isPublicUrl?: unknown;
    error?: unknown;
  } | null = null;
  if (rawText) {
    try {
      json = JSON.parse(rawText) as {
        results?: unknown;
        isPublicUrl?: unknown;
        error?: unknown;
      };
    } catch {
      json = null;
    }
  }

  if (!res.ok) {
    const errMsg =
      (json && typeof json.error === 'string' && json.error.trim()) ||
      `Reverse image search failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  const results = Array.isArray(json?.results)
    ? (json!.results as ReverseImageSearchResult[])
    : [];

  return {
    results,
    isPublicUrl: Boolean(json?.isPublicUrl),
  };
}
