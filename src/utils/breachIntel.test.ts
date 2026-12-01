import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  BREACH_PROMPT_LIMIT,
  BreachLookupError,
  buildBreachExposurePrompt,
  checkEmailBreaches,
  mergeBreachResults,
  parseXposedBreachAnalytics,
  parseXposedCheckEmailResponse,
  runBackendBreachCheck,
  sanitizeBreachQuery,
  type BreachRecord,
} from './breachIntel';

// Fixtures mirror real XposedOrNot payload shapes (captured 2026-12-01).
const CHECK_EMAIL_FOUND = {
  breaches: [['LinkedIn', 'Adobe', 'Neogen', 'LinkedIn']],
};
const CHECK_EMAIL_NOT_FOUND = { Error: 'Not found', email: null };

const ANALYTICS_FOUND = {
  BreachMetrics: {},
  BreachesSummary: { site: 'LinkedIn;Adobe;Neogen' },
  ExposedBreaches: {
    breaches_details: [
      {
        breach: 'Neogen',
        details: 'Neogen was breached in 2026.',
        domain: 'neogen.com',
        industry: 'Manufacturing',
        password_risk: 'unknown',
        verified: 'Yes',
        xposed_data: 'Email addresses;Names;Phone numbers;Names',
        xposed_date: '2026',
        xposed_records: 445899,
      },
      {
        breach: 'LinkedIn',
        details: 'LinkedIn scrape.',
        domain: 'linkedin.com',
        industry: 'Information Technology',
        password_risk: 'easytocrack',
        verified: 'Yes',
        xposed_data: 'Email addresses;Passwords',
        xposed_date: '2012',
        xposed_records: '164611595',
      },
      {
        breach: 'Adobe',
        domain: 'adobe.com',
        password_risk: 'PlainText',
        verified: 'No',
        xposed_data: 'Email addresses;Password hints;Passwords;Usernames',
        xposed_date: '2013',
        xposed_records: 152445165,
      },
    ],
  },
  ExposedPastes: null,
};
const ANALYTICS_NOT_FOUND = {
  BreachMetrics: null,
  BreachesSummary: { site: '' },
  ExposedBreaches: null,
  ExposedPastes: null,
};

const jsonResponse = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

describe('sanitizeBreachQuery', () => {
  it('lowercases valid emails and strips leading @ from usernames', () => {
    assert.deepEqual(sanitizeBreachQuery('  Alice@Example.COM ', 'email'), {
      valid: true,
      normalized: 'alice@example.com',
    });
    assert.deepEqual(sanitizeBreachQuery('@octocat', 'username'), {
      valid: true,
      normalized: 'octocat',
    });
  });

  it('rejects empty, malformed, or unsafe input', () => {
    assert.equal(sanitizeBreachQuery('   ', 'email').valid, false);
    assert.equal(sanitizeBreachQuery('not-an-email', 'email').valid, false);
    assert.equal(sanitizeBreachQuery('bad; rm -rf /', 'username').valid, false);
  });
});

describe('parseXposedCheckEmailResponse', () => {
  it('flattens nested breach-name arrays and de-duplicates', () => {
    assert.deepEqual(parseXposedCheckEmailResponse(CHECK_EMAIL_FOUND), [
      'LinkedIn',
      'Adobe',
      'Neogen',
    ]);
  });

  it('returns [] for the "Not found" payload and malformed input', () => {
    assert.deepEqual(parseXposedCheckEmailResponse(CHECK_EMAIL_NOT_FOUND), []);
    assert.deepEqual(parseXposedCheckEmailResponse(null), []);
    assert.deepEqual(parseXposedCheckEmailResponse({ breaches: 'x' }), []);
  });
});

describe('parseXposedBreachAnalytics', () => {
  it('maps breaches_details into breach_id / breach_date / data_classes records', () => {
    const records = parseXposedBreachAnalytics(ANALYTICS_FOUND);
    assert.equal(records.length, 3);

    const neogen = records.find((r) => r.breach_id === 'Neogen')!;
    assert.equal(neogen.breach_date, '2026');
    assert.deepEqual(neogen.data_classes, ['Email addresses', 'Names', 'Phone numbers']);
    assert.equal(neogen.records, 445899);
    assert.equal(neogen.verified, true);

    const linkedin = records.find((r) => r.breach_id === 'LinkedIn')!;
    assert.equal(linkedin.records, 164611595, 'parses numeric strings');
    assert.equal(linkedin.password_risk, 'easytocrack');

    const adobe = records.find((r) => r.breach_id === 'Adobe')!;
    assert.equal(adobe.password_risk, 'plaintext', 'normalizes case');
    assert.equal(adobe.verified, false);
    assert.equal(adobe.description, null);
  });

  it('returns [] when ExposedBreaches is null', () => {
    assert.deepEqual(parseXposedBreachAnalytics(ANALYTICS_NOT_FOUND), []);
  });
});

describe('mergeBreachResults', () => {
  it('keeps names lacking details as placeholder records and sorts newest first', () => {
    const detailed = parseXposedBreachAnalytics(ANALYTICS_FOUND).filter(
      (r) => r.breach_id !== 'Adobe',
    );
    const merged = mergeBreachResults(['Adobe', 'LinkedIn', 'Neogen'], detailed);

    assert.deepEqual(
      merged.map((r) => r.breach_id),
      ['Neogen', 'LinkedIn', 'Adobe'],
    );
    const adobe = merged.find((r) => r.breach_id === 'Adobe')!;
    assert.equal(adobe.breach_date, null);
    assert.deepEqual(adobe.data_classes, []);
  });
});

describe('checkEmailBreaches', () => {
  it('queries check-email then enriches from breach-analytics', async () => {
    const urls: string[] = [];
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      urls.push(url);
      return url.includes('/check-email/')
        ? jsonResponse(CHECK_EMAIL_FOUND)
        : jsonResponse(ANALYTICS_FOUND);
    };

    const res = await checkEmailBreaches({
      email: 'test@example.com',
      fetchImpl: mockFetch,
    });

    assert.equal(urls.length, 2);
    assert.ok(urls[0].endsWith('/v1/check-email/test%40example.com'));
    assert.ok(urls[1].includes('/v1/breach-analytics?email=test%40example.com'));
    assert.deepEqual(
      res.map((r) => r.breach_id),
      ['Neogen', 'Adobe', 'LinkedIn'],
    );
    assert.ok(res.every((r) => r.data_classes.length > 0));
  });

  it('returns [] for HTTP 200 "Not found" and HTTP 404 without calling analytics', async () => {
    for (const [body, status] of [
      [CHECK_EMAIL_NOT_FOUND, 200],
      [CHECK_EMAIL_NOT_FOUND, 404],
    ] as const) {
      let calls = 0;
      const mockFetch: typeof fetch = async () => {
        calls++;
        return jsonResponse(body, status);
      };
      const res = await checkEmailBreaches({
        email: 'nobody@example.com',
        fetchImpl: mockFetch,
      });
      assert.deepEqual(res, []);
      assert.equal(calls, 1, `status ${status} should skip enrichment`);
    }
  });

  it('falls back to names-only records when analytics enrichment fails', async () => {
    const mockFetch: typeof fetch = async (input) => {
      if (String(input).includes('/check-email/')) {
        return jsonResponse(CHECK_EMAIL_FOUND);
      }
      throw new Error('socket hang up');
    };
    const res = await checkEmailBreaches({
      email: 'test@example.com',
      fetchImpl: mockFetch,
    });
    assert.equal(res.length, 3);
    assert.ok(res.every((r) => r.data_classes.length === 0));
  });

  it('throws a 504 BreachLookupError on upstream timeout', async () => {
    const hangingFetch: typeof fetch = (_input, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          const err = new Error('aborted');
          err.name = 'AbortError';
          reject(err);
        });
      });

    await assert.rejects(
      () =>
        checkEmailBreaches({
          email: 'test@example.com',
          fetchImpl: hangingFetch,
          checkTimeoutMs: 30,
        }),
      (error: unknown) =>
        error instanceof BreachLookupError &&
        error.status === 504 &&
        error.code === 'UPSTREAM_TIMEOUT',
    );
  });

  it('throws a 429 BreachLookupError when rate limited', async () => {
    const mockFetch: typeof fetch = async () => jsonResponse({}, 429);
    await assert.rejects(
      () => checkEmailBreaches({ email: 'test@example.com', fetchImpl: mockFetch }),
      (error: unknown) => error instanceof BreachLookupError && error.status === 429,
    );
  });
});

describe('buildBreachExposurePrompt', () => {
  it('embeds the exact requested prompt, data classes, and password risk', () => {
    const breaches = parseXposedBreachAnalytics(ANALYTICS_FOUND);
    const prompt = buildBreachExposurePrompt({
      query: 'test@example.com',
      type: 'email',
      breaches,
    });

    assert.ok(
      prompt.includes(
        "Based on this breach history, what can we infer about the target's digital footprint? Note the types of services they use (e.g., gaming, fitness, tech forums), their risk profile (e.g., do they reuse passwords?), and any timeline of their online activity.",
      ),
    );
    assert.ok(prompt.includes('Adobe (date 2013'));
    assert.ok(prompt.includes('plaintext passwords'));
    assert.ok(prompt.includes('exposed: Email addresses, Password hints, Passwords, Usernames'));
  });

  it(`caps the prompt at ${BREACH_PROMPT_LIMIT} breaches`, () => {
    const many: BreachRecord[] = Array.from({ length: BREACH_PROMPT_LIMIT + 15 }, (_, i) => ({
      breach_id: `Breach${i}`,
      breach_date: '2020',
      data_classes: ['Email addresses'],
      domain: null,
      industry: null,
      records: null,
      password_risk: 'unknown',
      verified: true,
      description: null,
    }));
    const prompt = buildBreachExposurePrompt({ query: 'x@y.com', type: 'email', breaches: many });
    assert.ok(prompt.includes(`showing ${BREACH_PROMPT_LIMIT} of ${BREACH_PROMPT_LIMIT + 15}`));
    assert.ok(!prompt.includes(`- Breach${BREACH_PROMPT_LIMIT} (`));
  });
});

describe('runBackendBreachCheck', () => {
  it('POSTs { query, type } and returns the parsed array', async () => {
    let capturedUrl = '';
    let capturedBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      capturedBody = String(init?.body ?? '');
      return jsonResponse(parseXposedBreachAnalytics(ANALYTICS_FOUND));
    };
    const res = await runBackendBreachCheck({
      query: 'test@example.com',
      type: 'email',
      fetchImpl: mockFetch,
    });
    assert.equal(capturedUrl, '/api/osint/breach-check');
    assert.deepEqual(JSON.parse(capturedBody), { query: 'test@example.com', type: 'email' });
    assert.equal(res.length, 3);
  });

  it('surfaces backend error messages', async () => {
    const mockFetch: typeof fetch = async () =>
      jsonResponse({ error: 'Username breach lookups are not supported' }, 422);
    await assert.rejects(
      () => runBackendBreachCheck({ query: 'octocat', type: 'username', fetchImpl: mockFetch }),
      /not supported/,
    );
  });
});
