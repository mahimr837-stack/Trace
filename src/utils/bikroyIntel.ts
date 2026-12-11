export const BIKROY_BASE_URL = 'https://bikroy.com';
export const MAX_BIKROY_RESULTS = 10;

export interface BikroyListing {
  title: string;
  url: string;
  price: string | null;
  location: string | null;
  seller?: string | null;
}

export class BikroySearchError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'BikroySearchError';
    this.status = status;
    this.code = code;
  }
}

export function sanitizeBikroyQuery(
  rawQuery: unknown,
): { valid: true; query: string } | { valid: false; error: string } {
  const trimmed =
    typeof rawQuery === 'string'
      ? rawQuery.replace(/\s+/g, ' ').trim()
      : '';
  if (!trimmed) {
    return {
      valid: false,
      error:
        'Enter a Bangladeshi phone number or seller/item name (e.g., 01711000000 or Rahim).',
    };
  }
  if (trimmed.length > 120) {
    return {
      valid: false,
      error: 'Search query must be 120 characters or fewer.',
    };
  }
  return { valid: true, query: trimmed };
}

export function buildBikroySearchUrl(query: string): string {
  return `${BIKROY_BASE_URL}/en/ads/bangladesh?query=${encodeURIComponent(query.trim())}`;
}

export const BIKROY_SELLER_PROMPT =
  'Based on these active Bikroy listings, what can we infer about this seller? Are they selling personal items (indicating a private individual) or multiple similar items (indicating a commercial reseller)? What geographic area are they operating in based on the listing locations? Note any patterns.';

export function buildBikroySellerPrompt(params: {
  query: string;
  listings: BikroyListing[];
}): string {
  const payload = {
    query: params.query,
    listingCount: params.listings.length,
    listings: params.listings.slice(0, MAX_BIKROY_RESULTS).map((item) => ({
      title: item.title,
      price: item.price,
      location: item.location,
      seller: item.seller ?? null,
      url: item.url,
    })),
  };

  return `${BIKROY_SELLER_PROMPT}\n\nBikroy Active Listings (JSON):\n\`\`\`json\n${JSON.stringify(payload, null, 2)}\n\`\`\``;
}

export async function runBackendBikroySearch(params: {
  query: string;
  fetchImpl?: typeof fetch;
}): Promise<BikroyListing[]> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);

  let res: Response;
  try {
    res = await fetchFn('/api/osint/bikroy-search', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: params.query.trim() }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new Error(
      isAbort
        ? 'Bikroy search timed out after 15s.'
        : error instanceof Error
          ? `Network error contacting Bikroy endpoint: ${error.message}`
          : 'Network error contacting Bikroy endpoint.',
    );
  } finally {
    clearTimeout(timer);
  }

  const rawText = await res.text().catch(() => '');
  let json: unknown = null;
  if (rawText) {
    try {
      json = JSON.parse(rawText);
    } catch {
      json = null;
    }
  }

  if (!res.ok) {
    const errMsg =
      json &&
      typeof json === 'object' &&
      typeof (json as { error?: unknown }).error === 'string'
        ? (json as { error: string }).error
        : `Bikroy search failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  return Array.isArray(json) ? (json as BikroyListing[]) : [];
}
