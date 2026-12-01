import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildCodeFootprintPrompt,
  buildGitHubSearchUrl,
  CodeReconError,
  parseGitHubSearchResponse,
  runBackendCodeRecon,
  runGitHubCodeRecon,
  sanitizeCodeReconQuery,
} from './codeRecon';

const jsonResponse = (
  body: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...extraHeaders },
  });

describe('sanitizeCodeReconQuery & buildGitHubSearchUrl', () => {
  it('validates user, repo, and code queries and builds proper GitHub Search URLs', () => {
    assert.deepEqual(sanitizeCodeReconQuery('  octocat  ', 'user'), {
      valid: true,
      query: 'octocat',
      type: 'user',
    });
    assert.equal(
      buildGitHubSearchUrl('user:octocat', 'repo', 10),
      'https://api.github.com/search/repositories?q=user%3Aoctocat&per_page=10',
    );
    assert.equal(
      buildGitHubSearchUrl('octocat', 'user', 5),
      'https://api.github.com/search/users?q=octocat&per_page=5',
    );
    assert.equal(
      buildGitHubSearchUrl('org:acme secret', 'code', 10),
      'https://api.github.com/search/code?q=org%3Aacme%20secret&per_page=10',
    );
  });

  it('rejects empty queries, overly long queries, and invalid search types', () => {
    assert.equal(sanitizeCodeReconQuery('   ', 'repo').valid, false);
    assert.equal(sanitizeCodeReconQuery('a'.repeat(257), 'repo').valid, false);
    assert.equal(sanitizeCodeReconQuery('octocat', 'issues').valid, false);
  });
});

describe('parseGitHubSearchResponse', () => {
  it('parses GitHub users search payload', () => {
    const parsed = parseGitHubSearchResponse(
      {
        items: [
          {
            login: 'octocat',
            id: 583231,
            avatar_url: 'https://avatars.githubusercontent.com/u/583231?v=4',
            html_url: 'https://github.com/octocat',
            type: 'User',
          },
        ],
      },
      'user',
    );

    assert.deepEqual(parsed, [
      {
        kind: 'user',
        login: 'octocat',
        id: 583231,
        avatar_url: 'https://avatars.githubusercontent.com/u/583231?v=4',
        html_url: 'https://github.com/octocat',
        type: 'User',
      },
    ]);
  });

  it('parses GitHub repositories search payload', () => {
    const parsed = parseGitHubSearchResponse(
      {
        items: [
          {
            full_name: 'facebook/react',
            html_url: 'https://github.com/facebook/react',
            description: 'The library for web and native user interfaces.',
            language: 'JavaScript',
            stargazers_count: 230000,
          },
        ],
      },
      'repo',
    );

    assert.deepEqual(parsed, [
      {
        kind: 'repo',
        full_name: 'facebook/react',
        html_url: 'https://github.com/facebook/react',
        description: 'The library for web and native user interfaces.',
        language: 'JavaScript',
        stargazers_count: 230000,
      },
    ]);
  });

  it('parses GitHub code search payload', () => {
    const parsed = parseGitHubSearchResponse(
      {
        items: [
          {
            path: 'config/deploy.yml',
            html_url: 'https://github.com/acme/infra/blob/main/config/deploy.yml',
            repository: { full_name: 'acme/infra' },
          },
        ],
      },
      'code',
    );

    assert.deepEqual(parsed, [
      {
        kind: 'code',
        full_name: 'acme/infra',
        path: 'config/deploy.yml',
        html_url: 'https://github.com/acme/infra/blob/main/config/deploy.yml',
      },
    ]);
  });
});

describe('runGitHubCodeRecon', () => {
  it('handles GitHub HTTP 403 rate limits gracefully', async () => {
    const mockFetch: typeof fetch = async () =>
      jsonResponse(
        { message: 'API rate limit exceeded for 1.2.3.4' },
        403,
        { 'x-ratelimit-remaining': '0' },
      );

    await assert.rejects(
      () =>
        runGitHubCodeRecon({
          query: 'octocat',
          type: 'user',
          fetchImpl: mockFetch,
        }),
      (err: unknown) =>
        err instanceof CodeReconError &&
        err.status === 429 &&
        err.code === 'GITHUB_RATE_LIMITED',
    );
  });

  it('handles HTTP 401 auth required on code search and forwards optional Bearer token', async () => {
    let seenAuth: string | null = null;
    const mockFetch: typeof fetch = async (_input, init) => {
      const headers = (init?.headers ?? {}) as Record<string, string>;
      seenAuth = headers.Authorization ?? null;
      return jsonResponse({ message: 'Requires authentication' }, 401);
    };

    await assert.rejects(
      () =>
        runGitHubCodeRecon({
          query: 'org:acme token',
          type: 'code',
          token: 'ghp_test123',
          fetchImpl: mockFetch,
        }),
      (err: unknown) =>
        err instanceof CodeReconError &&
        err.status === 401 &&
        err.code === 'GITHUB_AUTH_REQUIRED',
    );
    assert.equal(seenAuth, 'Bearer ghp_test123');
  });

  it('throws 504 UPSTREAM_TIMEOUT when GitHub fetch aborts', async () => {
    const hangingFetch: typeof fetch = (_input, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          const err = new Error('Aborted');
          err.name = 'AbortError';
          reject(err);
        });
      });

    await assert.rejects(
      () =>
        runGitHubCodeRecon({
          query: 'octocat',
          type: 'user',
          fetchImpl: hangingFetch,
          timeoutMs: 30,
        }),
      (err: unknown) =>
        err instanceof CodeReconError &&
        err.status === 504 &&
        err.code === 'UPSTREAM_TIMEOUT',
    );
  });
});

describe('buildCodeFootprintPrompt & runBackendCodeRecon', () => {
  it('embeds exact requested developer profiling prompt and top results', () => {
    const prompt = buildCodeFootprintPrompt({
      query: 'user:octocat',
      type: 'repo',
      results: [
        {
          kind: 'repo',
          full_name: 'octocat/Hello-World',
          html_url: 'https://github.com/octocat/Hello-World',
          description: 'My first repository on GitHub!',
          language: 'Python',
          stargazers_count: 2500,
        },
      ],
    });

    assert.ok(
      prompt.includes(
        'Based on these GitHub search results, what can we infer about the developer or organization? Note their primary languages, project focus, and any potential operational security issues (e.g., exposed internal tooling, personal info in commit histories, or use of specific offensive security tools).',
      ),
    );
    assert.ok(prompt.includes('octocat/Hello-World [Python, 2500 stars]'));
  });

  it('POSTs { query, type } to /api/osint/code-recon', async () => {
    let capturedUrl = '';
    let capturedBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      capturedBody = String(init?.body ?? '');
      return jsonResponse([
        {
          kind: 'user',
          login: 'octocat',
          id: 583231,
          avatar_url: null,
          html_url: 'https://github.com/octocat',
          type: 'User',
        },
      ]);
    };

    const res = await runBackendCodeRecon({
      query: 'octocat',
      type: 'user',
      fetchImpl: mockFetch,
    });
    assert.equal(capturedUrl, '/api/osint/code-recon');
    assert.deepEqual(JSON.parse(capturedBody), { query: 'octocat', type: 'user' });
    assert.equal(res.length, 1);
  });
});
