export const BDJOBS_BASE_URL = 'https://jobs.bdjobs.com';
export const MAX_BDJOBS_RESULTS = 10;

export interface BdjobsListing {
  jobTitle: string;
  company: string | null;
  location: string | null;
  deadline: string | null;
  url: string;
}

export class BdjobsSearchError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'BdjobsSearchError';
    this.status = status;
    this.code = code;
  }
}

export function sanitizeBdjobsQuery(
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
        'Enter a name, email, or company name to search BDJobs (e.g., Grameenphone or Software Engineer).',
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

export function buildBdjobsSearchUrl(query: string): string {
  return `${BDJOBS_BASE_URL}/jobsearch.asp?txtsearch=${encodeURIComponent(query.trim())}`;
}

export const BDJOBS_EMPLOYMENT_PROMPT =
  'Based on these BDJobs search results, what can we infer about the target? If searching by name/email, does this reveal their current or past employment history, or the types of roles they apply for? If searching by company, does this reveal their current hiring focus, tech stack, or expansion plans?';

export function buildBdjobsEmploymentPrompt(params: {
  query: string;
  listings: BdjobsListing[];
}): string {
  const payload = {
    query: params.query,
    listingCount: params.listings.length,
    listings: params.listings.slice(0, MAX_BDJOBS_RESULTS).map((item) => ({
      jobTitle: item.jobTitle,
      company: item.company,
      location: item.location,
      deadline: item.deadline,
      url: item.url,
    })),
  };

  return `${BDJOBS_EMPLOYMENT_PROMPT}\n\nBDJobs Search Results (JSON):\n\`\`\`json\n${JSON.stringify(payload, null, 2)}\n\`\`\``;
}

export async function runBackendBdjobsSearch(params: {
  query: string;
  fetchImpl?: typeof fetch;
}): Promise<BdjobsListing[]> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);

  let res: Response;
  try {
    res = await fetchFn('/api/osint/bdjobs-search', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: params.query.trim() }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new Error(
      isAbort
        ? 'BDJobs search timed out after 15s.'
        : error instanceof Error
          ? `Network error contacting BDJobs endpoint: ${error.message}`
          : 'Network error contacting BDJobs endpoint.',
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
        : `BDJobs search failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  return Array.isArray(json) ? (json as BdjobsListing[]) : [];
}
