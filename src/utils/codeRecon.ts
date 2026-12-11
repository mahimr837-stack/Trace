import { readGlobalSettings } from './globalSettings';

export type CodeReconType = 'user' | 'repo' | 'code';

export interface GitHubUserResult {
  kind: 'user';
  login: string;
  id: number;
  avatar_url: string | null;
  html_url: string;
  type: string;
}

export interface GitHubRepoResult {
  kind: 'repo';
  full_name: string;
  html_url: string;
  description: string | null;
  language: string | null;
  stargazers_count: number;
}

export interface GitHubCodeResult {
  kind: 'code';
  full_name: string;
  path: string;
  html_url: string;
}

export type CodeReconResultItem =
  | GitHubUserResult
  | GitHubRepoResult
  | GitHubCodeResult;

export const GITHUB_API_BASE = 'https://api.github.com';

export class CodeReconError extends Error {
  status: number;
  code: string;
  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'CodeReconError';
    this.status = status;
    this.code = code;
  }
}

export function sanitizeCodeReconQuery(
  rawQuery: string,
  rawType: unknown,
): {
  valid: boolean;
  query: string;
  type: CodeReconType;
  error?: string;
} {
  const query = rawQuery.trim();
  const type: CodeReconType =
    rawType === 'user' || rawType === 'repo' || rawType === 'code'
      ? rawType
      : 'repo';

  if (
    rawType !== undefined &&
    rawType !== 'user' &&
    rawType !== 'repo' &&
    rawType !== 'code'
  ) {
    return {
      valid: false,
      query: '',
      type: 'repo',
      error: "Invalid search type. Expected 'user', 'repo', or 'code'.",
    };
  }

  if (!query) {
    return {
      valid: false,
      query: '',
      type,
      error: 'Enter a GitHub search query (username, repo keyword, or code snippet).',
    };
  }

  if (query.length > 256) {
    return {
      valid: false,
      query: '',
      type,
      error: 'GitHub search query must be 256 characters or fewer.',
    };
  }

  return { valid: true, query, type };
}

export function buildGitHubSearchUrl(
  query: string,
  type: CodeReconType,
  perPage = 10,
): string {
  const endpoint =
    type === 'user'
      ? 'users'
      : type === 'repo'
        ? 'repositories'
        : 'code';
  return `${GITHUB_API_BASE}/search/${endpoint}?q=${encodeURIComponent(query)}&per_page=${perPage}`;
}

function cleanStr(value: unknown): string | null {
  return typeof value === 'string' && value.trim() ? value.trim() : null;
}

export function parseGitHubSearchResponse(
  json: unknown,
  type: CodeReconType,
): CodeReconResultItem[] {
  if (!json || typeof json !== 'object') return [];
  const items = (json as { items?: unknown }).items;
  if (!Array.isArray(items)) return [];

  if (type === 'user') {
    const out: GitHubUserResult[] = [];
    for (const raw of items) {
      if (!raw || typeof raw !== 'object') continue;
      const u = raw as Record<string, unknown>;
      const login = cleanStr(u.login);
      const htmlUrl = cleanStr(u.html_url);
      if (!login || !htmlUrl) continue;
      out.push({
        kind: 'user',
        login,
        id: typeof u.id === 'number' && Number.isFinite(u.id) ? u.id : 0,
        avatar_url: cleanStr(u.avatar_url),
        html_url: htmlUrl,
        type: cleanStr(u.type) ?? 'User',
      });
    }
    return out;
  }

  if (type === 'repo') {
    const out: GitHubRepoResult[] = [];
    for (const raw of items) {
      if (!raw || typeof raw !== 'object') continue;
      const r = raw as Record<string, unknown>;
      const fullName = cleanStr(r.full_name);
      const htmlUrl = cleanStr(r.html_url);
      if (!fullName || !htmlUrl) continue;
      out.push({
        kind: 'repo',
        full_name: fullName,
        html_url: htmlUrl,
        description: cleanStr(r.description),
        language: cleanStr(r.language),
        stargazers_count:
          typeof r.stargazers_count === 'number' &&
          Number.isFinite(r.stargazers_count)
            ? r.stargazers_count
            : 0,
      });
    }
    return out;
  }

  // type === 'code'
  const out: GitHubCodeResult[] = [];
  for (const raw of items) {
    if (!raw || typeof raw !== 'object') continue;
    const c = raw as {
      path?: unknown;
      html_url?: unknown;
      repository?: { full_name?: unknown };
    };
    const fullName = cleanStr(c.repository?.full_name);
    const path = cleanStr(c.path);
    const htmlUrl = cleanStr(c.html_url);
    if (!fullName || !path || !htmlUrl) continue;
    out.push({
      kind: 'code',
      full_name: fullName,
      path,
      html_url: htmlUrl,
    });
  }
  return out;
}

function formatRateLimitMessage(headers: Headers, type: CodeReconType): string {
  const resetHeader = headers.get('x-ratelimit-reset');
  let resetHint = '';
  if (resetHeader && /^\d+$/.test(resetHeader)) {
    const resetSec = Number(resetHeader);
    const waitSec = Math.max(0, Math.ceil(resetSec - Date.now() / 1000));
    if (waitSec > 0 && waitSec <= 3600) {
      resetHint = ` Resets in ~${waitSec}s.`;
    }
  }
  if (type === 'code') {
    return `GitHub Code Search rate-limited or requires authentication.${resetHint} Set GITHUB_TOKEN in .env for authenticated code search.`;
  }
  return `GitHub Search API rate limit reached (unauthenticated limit: 10 req/min).${resetHint} Wait briefly or set GITHUB_TOKEN in .env.`;
}

export async function runGitHubCodeRecon(params: {
  query: string;
  type: CodeReconType;
  token?: string;
  perPage?: number;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<CodeReconResultItem[]> {
  const {
    query,
    type,
    token,
    perPage = 10,
    timeoutMs = 10_000,
    fetchImpl = fetch,
  } = params;

  const sanitized = sanitizeCodeReconQuery(query, type);
  if (!sanitized.valid) {
    throw new CodeReconError(
      sanitized.error || 'Invalid GitHub search query.',
      400,
      'INVALID_QUERY',
    );
  }

  const url = buildGitHubSearchUrl(sanitized.query, sanitized.type, perPage);
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'TraceOSINT/1.0 (+https://github.com/mahimr837-stack/Trace)',
    'X-GitHub-Api-Version': '2022-11-28',
  };
  if (token?.trim()) {
    headers.Authorization = `Bearer ${token.trim()}`;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let res: Response;
  try {
    res = await fetchImpl(url, {
      method: 'GET',
      headers,
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new CodeReconError(
      isAbort
        ? `GitHub API search timed out after ${Math.round(timeoutMs / 1000)}s.`
        : 'Network error contacting GitHub API.',
      504,
      isAbort ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_NETWORK_ERROR',
    );
  } finally {
    clearTimeout(timer);
  }

  const rawText = await res.text().catch(() => '');
  let json: unknown = null;
  if (rawText.trim()) {
    try {
      json = JSON.parse(rawText);
    } catch {
      json = null;
    }
  }

  const apiMessage =
    json &&
    typeof json === 'object' &&
    typeof (json as { message?: unknown }).message === 'string'
      ? (json as { message: string }).message
      : '';

  if (res.status === 401) {
    throw new CodeReconError(
      sanitized.type === 'code'
        ? 'GitHub Code Search requires authentication. Set GITHUB_TOKEN in .env or search Users / Repositories.'
        : `GitHub API authentication error: ${apiMessage || 'Unauthorized'}`,
      401,
      'GITHUB_AUTH_REQUIRED',
    );
  }

  if (res.status === 403 || res.status === 429) {
    const remaining = res.headers.get('x-ratelimit-remaining');
    const isRateLimit =
      res.status === 429 ||
      remaining === '0' ||
      /rate limit/i.test(apiMessage);
    throw new CodeReconError(
      isRateLimit
        ? formatRateLimitMessage(res.headers, sanitized.type)
        : `GitHub API forbidden: ${apiMessage || 'HTTP 403'}`,
      429,
      'GITHUB_RATE_LIMITED',
    );
  }

  if (res.status === 422) {
    throw new CodeReconError(
      `GitHub rejected the search query syntax: ${apiMessage || 'Unprocessable query'}`,
      400,
      'INVALID_QUERY',
    );
  }

  if (!res.ok) {
    throw new CodeReconError(
      `GitHub API returned HTTP ${res.status}${apiMessage ? `: ${apiMessage}` : ''}.`,
      502,
      'UPSTREAM_ERROR',
    );
  }

  return parseGitHubSearchResponse(json, sanitized.type);
}

/**
 * Builds the LLM developer/organization footprint profiling prompt from top GitHub search results.
 */
export function buildCodeFootprintPrompt(params: {
  query: string;
  type: CodeReconType;
  results: CodeReconResultItem[];
}): string {
  const topResults = params.results.slice(0, 15);
  const typeLabel =
    params.type === 'user'
      ? 'Users'
      : params.type === 'repo'
        ? 'Repositories'
        : 'Code Snippets';

  const lines: string[] = [
    'Based on these GitHub search results, what can we infer about the developer or organization? Note their primary languages, project focus, and any potential operational security issues (e.g., exposed internal tooling, personal info in commit histories, or use of specific offensive security tools).',
    '',
    `Search Query (${typeLabel}): ${params.query}`,
    `Top Results (${topResults.length} of ${params.results.length}):`,
  ];

  for (const item of topResults) {
    if (item.kind === 'user') {
      lines.push(
        `- User: ${item.login} (id=${item.id}, type=${item.type}) — ${item.html_url}`,
      );
    } else if (item.kind === 'repo') {
      const lang = item.language ?? 'Unknown';
      const desc = item.description ? ` — ${item.description}` : '';
      lines.push(
        `- Repo: ${item.full_name} [${lang}, ${item.stargazers_count} stars]${desc} (${item.html_url})`,
      );
    } else {
      lines.push(
        `- Code: ${item.full_name} :: ${item.path} (${item.html_url})`,
      );
    }
  }

  lines.push(
    '',
    'Keep the profile concise, structured, and strictly grounded in the observed GitHub results without overstating attribution.',
  );

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/code-recon`.
 */
export async function runBackendCodeRecon(params: {
  query: string;
  type: CodeReconType;
  fetchImpl?: typeof fetch;
}): Promise<CodeReconResultItem[]> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20_000);
  const { githubToken } = readGlobalSettings();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  if (githubToken) {
    headers['x-github-token'] = githubToken;
  }

  let res: Response;
  try {
    res = await fetchFn('/api/osint/code-recon', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        query: params.query.trim(),
        type: params.type,
      }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new Error(
      isAbort
        ? 'GitHub search request timed out after 20s.'
        : error instanceof Error
          ? `Network error running GitHub search: ${error.message}`
          : 'Network error running GitHub search.',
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
        : `GitHub search failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  return Array.isArray(json) ? (json as CodeReconResultItem[]) : [];
}
