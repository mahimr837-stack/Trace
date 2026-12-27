import axios from 'axios';
import * as cheerio from 'cheerio';
import {
  BIKROY_BASE_URL,
  BikroySearchError,
  buildBikroySearchUrl,
  MAX_BIKROY_RESULTS,
  type BikroyListing,
} from './bikroyIntel';

export const BIKROY_USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

function cleanText(raw: string | undefined | null): string | null {
  if (!raw) return null;
  const collapsed = raw.replace(/\s+/g, ' ').trim();
  return collapsed.length > 0 ? collapsed : null;
}

function resolveBikroyUrl(href: string | undefined | null): string | null {
  if (!href) return null;
  const trimmed = href.trim();
  if (!trimmed || trimmed.startsWith('javascript:')) return null;
  try {
    const parsed = new URL(trimmed, BIKROY_BASE_URL);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

/**
 * Parses Bikroy classifieds HTML via cheerio and extracts up to `limit` listing cards.
 */
export function parseBikroyListingsHtml(
  html: string,
  limit = MAX_BIKROY_RESULTS,
): BikroyListing[] {
  if (typeof html !== 'string' || !html.trim()) return [];

  const $ = cheerio.load(html);
  const listings: BikroyListing[] = [];
  const seenUrls = new Set<string>();

  const cardSelector = [
    'li.normal-ad',
    'li[class*="normal-ad"]',
    'li[class*="top-ads"]',
    '.normal-ad--content',
    '[class*="normal-ad--content"]',
  ].join(', ');

  const candidateCards = $(cardSelector);

  const extractFromElement = (el: cheerio.Element) => {
    if (listings.length >= limit) return;
    const $card = $(el);

    const anchor = $card.is('a')
      ? $card
      : $card.find('a[href*="/ad/"], a[href]').first();
    const url = resolveBikroyUrl(anchor.attr('href'));
    if (!url || seenUrls.has(url)) return;

    const title =
      cleanText(
        $card
          .find(
            'h2, h3, [class*="heading"], [class*="title"], [data-testid="ad-title"]',
          )
          .first()
          .text(),
      ) ??
      cleanText(anchor.attr('title')) ??
      cleanText(anchor.text());

    if (!title) return;

    const price = cleanText(
      $card.find('[class*="price"], [data-testid="ad-price"]').first().text(),
    );

    const location = cleanText(
      $card
        .find(
          '[class*="location"], [class*="description"], [data-testid="ad-location"]',
        )
        .first()
        .text(),
    );

    const seller = cleanText(
      $card.find('[class*="member"], [class*="seller"], [class*="shop"]').first().text(),
    );

    seenUrls.add(url);
    listings.push({
      title,
      url,
      price,
      location,
      ...(seller ? { seller } : {}),
    });
  };

  if (candidateCards.length > 0) {
    candidateCards.each((_idx, el) => extractFromElement(el));
  }

  // Fallback for alternate markup: direct ad detail links (`/en/ad/...` or `/bn/ad/...`)
  if (listings.length === 0) {
    $('a[href*="/ad/"]').each((_idx, el) => {
      if (listings.length >= limit) return;
      const $a = $(el);
      const $parent = $a.closest('li, article, div');
      extractFromElement($parent.length > 0 ? $parent.get(0)! : el);
    });
  }

  return listings;
}

export interface BikroyAxiosLikeResponse {
  status: number;
  data: unknown;
}

export type BikroyAxiosGetFn = (
  url: string,
  config: {
    headers: Record<string, string>;
    timeout: number;
    validateStatus: (status: number) => boolean;
  },
) => Promise<BikroyAxiosLikeResponse>;

export function isBikroyCloudflareChallengeHtml(html: string): boolean {
  if (!html) return false;
  return /just a moment\.\.\.|cf-browser-verification|cf-turnstile|cdn-cgi\/challenge-platform|attention required!\s*\|\s*cloudflare|verify you are human/i.test(
    html,
  );
}

export async function runBikroySearch(params: {
  query: string;
  limit?: number;
  timeoutMs?: number;
  axiosGet?: BikroyAxiosGetFn;
}): Promise<BikroyListing[]> {
  const {
    query,
    limit = MAX_BIKROY_RESULTS,
    timeoutMs = 10_000,
    axiosGet = (url, cfg) => axios.get(url, cfg),
  } = params;

  const targetUrl = buildBikroySearchUrl(query);

  let response: BikroyAxiosLikeResponse;
  try {
    response = await axiosGet(targetUrl, {
      headers: {
        'User-Agent': BIKROY_USER_AGENT,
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
      throw new BikroySearchError(
        `Bikroy request timed out after ${Math.round(timeoutMs / 1000)}s.`,
        504,
        'BIKROY_TIMEOUT',
      );
    }
    throw new BikroySearchError(
      error instanceof Error
        ? `Failed to reach Bikroy: ${error.message}`
        : 'Failed to reach Bikroy.',
      502,
      'BIKROY_NETWORK_ERROR',
    );
  }

  const html = typeof response.data === 'string' ? response.data : '';

  if (isBikroyCloudflareChallengeHtml(html)) {
    throw new BikroySearchError(
      'Bikroy blocked the automated request with a Cloudflare WAF challenge (HTTP 403).',
      403,
      'WAF_BLOCKED',
    );
  }

  if (response.status === 403) {
    throw new BikroySearchError(
      'Bikroy blocked the automated request (HTTP 403 / WAF). Try again later or refine the query.',
      403,
      'BIKROY_BLOCKED',
    );
  }

  if (response.status === 429) {
    throw new BikroySearchError(
      'Bikroy rate limit reached (HTTP 429). Wait briefly and try again.',
      429,
      'BIKROY_RATE_LIMITED',
    );
  }

  if (response.status === 404) {
    return [];
  }

  if (response.status < 200 || response.status >= 300) {
    throw new BikroySearchError(
      `Bikroy returned HTTP ${response.status}.`,
      502,
      'BIKROY_UPSTREAM_ERROR',
    );
  }

  return parseBikroyListingsHtml(html, limit);
}
