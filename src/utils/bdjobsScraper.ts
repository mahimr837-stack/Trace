import axios from 'axios';
import * as cheerio from 'cheerio';
import {
  BDJOBS_BASE_URL,
  BdjobsSearchError,
  buildBdjobsSearchUrl,
  MAX_BDJOBS_RESULTS,
  type BdjobsListing,
} from './bdjobsIntel';

export const BDJOBS_USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const WAF_OR_CAPTCHA_PATTERNS: readonly RegExp[] = [
  /cf-browser-verification/i,
  /cf-turnstile/i,
  /cdn-cgi\/challenge-platform/i,
  /just a moment\.\.\./i,
  /attention required!\s*\|\s*cloudflare/i,
  /verify you are human/i,
  /g-recaptcha/i,
  /h-captcha/i,
];

export function isCloudflareOrCaptchaHtml(html: string): boolean {
  if (!html) return false;
  return WAF_OR_CAPTCHA_PATTERNS.some((pattern) => pattern.test(html));
}

function cleanText(raw: string | undefined | null): string | null {
  if (!raw) return null;
  const collapsed = raw.replace(/\s+/g, ' ').trim();
  return collapsed.length > 0 ? collapsed : null;
}

function cleanDeadline(raw: string | undefined | null): string | null {
  const text = cleanText(raw);
  if (!text) return null;
  const stripped = text.replace(/^deadline\s*[:\-]?\s*/i, '').trim();
  return stripped || text;
}

function resolveBdjobsUrl(href: string | undefined | null): string | null {
  if (!href) return null;
  const trimmed = href.trim();
  if (!trimmed || trimmed.startsWith('javascript:')) return null;
  try {
    const parsed = new URL(trimmed, `${BDJOBS_BASE_URL}/`);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

/**
 * Parses BDJobs search HTML via cheerio and extracts up to `limit` job listings.
 */
export function parseBdjobsListingsHtml(
  html: string,
  limit = MAX_BDJOBS_RESULTS,
): BdjobsListing[] {
  if (typeof html !== 'string' || !html.trim()) return [];

  const $ = cheerio.load(html);
  const listings: BdjobsListing[] = [];
  const seenUrls = new Set<string>();

  const titleBlocks = $('div.job-title-text, .job-title-text');

  const extractFromCard = ($card: cheerio.Cheerio<cheerio.Element>) => {
    if (listings.length >= limit) return;

    const $titleBox = $card.is('.job-title-text')
      ? $card
      : $card.find('div.job-title-text, .job-title-text').first();

    const $link = $titleBox.find('a[href]').first().length
      ? $titleBox.find('a[href]').first()
      : $card.find('a[href*="jobdetails"], a[href]').first();

    const url = resolveBdjobsUrl($link.attr('href'));
    if (!url || seenUrls.has(url)) return;

    const jobTitle =
      cleanText($link.text()) ??
      cleanText($titleBox.text()) ??
      cleanText($card.find('h2, h3, [class*="job-title"]').first().text());

    if (!jobTitle) return;

    const company = cleanText(
      $card
        .find('.comp-name-text, [class*="comp-name"], [class*="company-name"]')
        .first()
        .text(),
    );

    const location = cleanText(
      $card
        .find('.locon-text-d, .locon-text, [class*="location"]')
        .first()
        .text(),
    );

    const deadline = cleanDeadline(
      $card
        .find('.dead-text-d, .dead-text, [class*="deadline"]')
        .first()
        .text(),
    );

    seenUrls.add(url);
    listings.push({
      jobTitle,
      company,
      location,
      deadline,
      url,
    });
  };

  const wrappers = $(
    '.sout-jobs-wrapper, .norm-jobs-wrapper, .featured-wrap, .job-card, [class*="jobs-wrapper"]',
  );

  if (wrappers.length > 0) {
    wrappers.each((_idx, el) => extractFromCard($(el)));
  }

  if (listings.length === 0 && titleBlocks.length > 0) {
    titleBlocks.each((_idx, el) => {
      const $parent = $(el).closest('li, article, .row, div.col-sm-12, div');
      extractFromCard($parent.length > 0 ? $parent : $(el));
    });
  }

  // Fallback for direct jobdetails links
  if (listings.length === 0) {
    $('a[href*="jobdetails"]').each((_idx, el) => {
      if (listings.length >= limit) return;
      const $parent = $(el).closest('li, article, .row, div');
      extractFromCard($parent.length > 0 ? $parent : $(el));
    });
  }

  return listings;
}

export interface BdjobsAxiosLikeResponse {
  status: number;
  data: unknown;
}

export type BdjobsAxiosGetFn = (
  url: string,
  config: {
    headers: Record<string, string>;
    timeout: number;
    validateStatus: (status: number) => boolean;
  },
) => Promise<BdjobsAxiosLikeResponse>;

export async function runBdjobsSearch(params: {
  query: string;
  limit?: number;
  timeoutMs?: number;
  axiosGet?: BdjobsAxiosGetFn;
}): Promise<BdjobsListing[]> {
  const {
    query,
    limit = MAX_BDJOBS_RESULTS,
    timeoutMs = 10_000,
    axiosGet = (url, cfg) => axios.get(url, cfg),
  } = params;

  const targetUrl = buildBdjobsSearchUrl(query);

  let response: BdjobsAxiosLikeResponse;
  try {
    response = await axiosGet(targetUrl, {
      headers: {
        'User-Agent': BDJOBS_USER_AGENT,
        Accept:
          'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
      },
      timeout: timeoutMs,
      validateStatus: () => true,
    });
  } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    const isTimeout =
      code === 'ECONNABORTED' ||
      code === 'ETIMEDOUT' ||
      (error instanceof Error && /timeout|abort/i.test(error.message));
    if (isTimeout) {
      throw new BdjobsSearchError(
        `BDJobs request timed out after ${Math.round(timeoutMs / 1000)}s.`,
        504,
        'BDJOBS_TIMEOUT',
      );
    }
    throw new BdjobsSearchError(
      error instanceof Error
        ? `Failed to reach BDJobs: ${error.message}`
        : 'Failed to reach BDJobs.',
      502,
      'BDJOBS_NETWORK_ERROR',
    );
  }

  const html = typeof response.data === 'string' ? response.data : '';

  if (
    response.status === 403 ||
    response.status === 503 ||
    isCloudflareOrCaptchaHtml(html)
  ) {
    throw new BdjobsSearchError(
      'BDJobs WAF / Cloudflare blocked the automated request (HTTP 403 or CAPTCHA challenge).',
      403,
      'BDJOBS_WAF_BLOCKED',
    );
  }

  if (response.status === 429) {
    throw new BdjobsSearchError(
      'BDJobs rate limit reached (HTTP 429). Wait briefly and try again.',
      429,
      'BDJOBS_RATE_LIMITED',
    );
  }

  if (response.status === 404 || response.status < 200 || response.status >= 300) {
    throw new BdjobsSearchError(
      `BDJobs upstream search endpoint returned HTTP ${response.status} (endpoint moved or unavailable).`,
      502,
      'UPSTREAM_MOVED',
    );
  }

  return parseBdjobsListingsHtml(html, limit);
}
