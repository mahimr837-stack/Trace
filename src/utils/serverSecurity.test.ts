import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type { Request, Response } from 'express';
import {
  canFallbackToServerEnvKey,
  createIpRateLimitMiddleware,
  createNonLoopbackPinMiddleware,
  IpRateLimiter,
  isAllowedWsOrigin,
  isKnownDefaultProviderBaseUrl,
  isLoopbackAddress,
  isValidPinMatch,
  LARGE_BODY_ROUTES,
  normalizeClientIp,
  PinAttemptTracker,
  requiresCallerKeyForCustomBaseUrl,
  securityHeadersMiddleware,
} from './serverSecurity';

function createMockReqRes(opts: {
  remoteAddress?: string;
  method?: string;
  headers?: Record<string, string>;
}) {
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(opts.headers ?? {})) {
    headers[k.toLowerCase()] = v;
  }
  const req = {
    method: opts.method ?? 'POST',
    headers,
    socket: { remoteAddress: opts.remoteAddress },
  } as unknown as Request;

  const responseHeaders: Record<string, string> = {};
  let statusCode = 200;
  let jsonBody: unknown = null;

  const res = {
    setHeader(name: string, value: string) {
      responseHeaders[name.toLowerCase()] = value;
      return this;
    },
    status(code: number) {
      statusCode = code;
      return this;
    },
    json(payload: unknown) {
      jsonBody = payload;
      return this;
    },
  } as unknown as Response;

  return {
    req,
    res,
    getStatus: () => statusCode,
    getBody: () => jsonBody,
    getHeaders: () => responseHeaders,
  };
}

describe('serverSecurity helpers', () => {
  it('normalizes IPv4-mapped IPv6 addresses and detects loopback accurately', () => {
    assert.equal(normalizeClientIp('::ffff:127.0.0.1'), '127.0.0.1');
    assert.equal(normalizeClientIp('::ffff:192.168.1.42'), '192.168.1.42');
    assert.equal(isLoopbackAddress('127.0.0.1'), true);
    assert.equal(isLoopbackAddress('::1'), true);
    assert.equal(isLoopbackAddress('::ffff:127.0.0.1'), true);
    assert.equal(isLoopbackAddress('192.168.1.42'), false);
    assert.equal(isLoopbackAddress('::ffff:192.168.1.42'), false);
    assert.equal(isLoopbackAddress(undefined), false);
  });

  it('compares PINs in constant time', () => {
    assert.equal(isValidPinMatch('123456', '123456'), true);
    assert.equal(isValidPinMatch('123456', '654321'), false);
    assert.equal(isValidPinMatch('12345', '123456'), false);
  });

  it('validates WebSocket /sync Origin headers against localhost, 127.0.0.1, and configured LAN IP', () => {
    const opts = {
      configuredHost: '192.168.1.25',
      lanIps: ['192.168.1.25', '10.0.0.8'],
      allowedOrigins: ['http://localhost:3000'],
    };

    assert.equal(isAllowedWsOrigin(undefined, opts), true);
    assert.equal(isAllowedWsOrigin('', opts), true);
    assert.equal(isAllowedWsOrigin('http://localhost:3000', opts), true);
    assert.equal(isAllowedWsOrigin('http://127.0.0.1:5173', opts), true);
    assert.equal(isAllowedWsOrigin('http://[::1]:3000', opts), true);
    assert.equal(isAllowedWsOrigin('http://192.168.1.25:3000', opts), true);
    assert.equal(isAllowedWsOrigin('https://10.0.0.8:3000', opts), true);

    assert.equal(isAllowedWsOrigin('https://evil.example.com', opts), false);
    assert.equal(isAllowedWsOrigin('http://192.168.1.99:3000', opts), false);
    assert.equal(isAllowedWsOrigin('javascript:alert(1)', opts), false);
    assert.equal(isAllowedWsOrigin('not-a-valid-url', opts), false);
  });

  it('locks out an IP for 60 seconds after 5 failed PIN attempts and unlocks afterward', () => {
    const tracker = new PinAttemptTracker(5, 60_000);
    const t0 = 1_000_000;

    for (let i = 1; i <= 4; i += 1) {
      const res = tracker.recordFailure('::ffff:192.168.1.50', t0 + i * 100);
      assert.equal(res.failures, i);
      assert.equal(res.locked, false);
    }

    const fifth = tracker.recordFailure('192.168.1.50', t0 + 500);
    assert.equal(fifth.failures, 5);
    assert.equal(fifth.locked, true);
    assert.equal(fifth.retryAfterMs, 60_000);

    // Locked during the 60s window
    const midCheck = tracker.isLockedOut('192.168.1.50', t0 + 30_500);
    assert.equal(midCheck.locked, true);
    assert.equal(midCheck.retryAfterMs, 30_000);

    // Other IPs unaffected
    assert.equal(tracker.isLockedOut('192.168.1.51', t0 + 30_500).locked, false);

    // Unlocked after 60s window expires
    const afterCheck = tracker.isLockedOut('192.168.1.50', t0 + 60_501);
    assert.equal(afterCheck.locked, false);
  });

  it('exempts loopback callers and enforces X-Trace-Pin + lockout on non-loopback /api/* routes', () => {
    const tracker = new PinAttemptTracker(5, 60_000);
    const middleware = createNonLoopbackPinMiddleware({
      expectedPin: '482910',
      pinAttemptTracker: tracker,
    });

    // Loopback exempt without header
    {
      const mock = createMockReqRes({ remoteAddress: '127.0.0.1' });
      let calledNext = false;
      middleware(mock.req, mock.res, () => {
        calledNext = true;
      });
      assert.equal(calledNext, true);
    }

    // Non-loopback without PIN -> 401
    {
      const mock = createMockReqRes({ remoteAddress: '192.168.1.77' });
      let calledNext = false;
      middleware(mock.req, mock.res, () => {
        calledNext = true;
      });
      assert.equal(calledNext, false);
      assert.equal(mock.getStatus(), 401);
      assert.equal(
        (mock.getBody() as { code?: string }).code,
        'INVALID_TRACE_PIN',
      );
    }

    // Non-loopback with valid PIN -> allowed
    {
      const mock = createMockReqRes({
        remoteAddress: '192.168.1.77',
        headers: { 'x-trace-pin': '482910' },
      });
      let calledNext = false;
      middleware(mock.req, mock.res, () => {
        calledNext = true;
      });
      assert.equal(calledNext, true);
    }

    // 5 consecutive failures trigger lockout
    for (let i = 0; i < 5; i += 1) {
      const mock = createMockReqRes({
        remoteAddress: '192.168.1.88',
        headers: { 'x-trace-pin': '000000' },
      });
      middleware(mock.req, mock.res, () => {});
      assert.equal(mock.getStatus(), 401);
      if (i === 4) {
        assert.equal(
          (mock.getBody() as { code?: string }).code,
          'PIN_LOCKED_OUT',
        );
      }
    }

    // Even valid PIN is rejected while locked out
    {
      const mock = createMockReqRes({
        remoteAddress: '192.168.1.88',
        headers: { 'x-trace-pin': '482910' },
      });
      let calledNext = false;
      middleware(mock.req, mock.res, () => {
        calledNext = true;
      });
      assert.equal(calledNext, false);
      assert.equal(mock.getStatus(), 401);
      assert.equal(
        (mock.getBody() as { code?: string }).code,
        'PIN_LOCKED_OUT',
      );
    }
  });

  it('enforces per-IP rate limiting (5 req/min) and returns HTTP 429', () => {
    const limiter = new IpRateLimiter(5, 60_000);
    const t0 = 5_000_000;
    for (let i = 0; i < 5; i += 1) {
      const check = limiter.check('127.0.0.1', t0 + i * 1000);
      assert.equal(check.allowed, true);
    }
    const sixth = limiter.check('::ffff:127.0.0.1', t0 + 10_000);
    assert.equal(sixth.allowed, false);
    assert.ok(sixth.retryAfterMs > 0);

    // Allowed again after window slides past oldest request
    const afterWindow = limiter.check('127.0.0.1', t0 + 60_001);
    assert.equal(afterWindow.allowed, true);

    // Middleware returns 429 with Retry-After
    const mw = createIpRateLimitMiddleware({
      maxRequests: 2,
      windowMs: 60_000,
      label: '/api/osint/domain-recon',
    });
    for (let i = 0; i < 2; i += 1) {
      const mock = createMockReqRes({ remoteAddress: '10.0.0.5' });
      let nextCalled = false;
      mw(mock.req, mock.res, () => {
        nextCalled = true;
      });
      assert.equal(nextCalled, true);
    }
    const blocked = createMockReqRes({ remoteAddress: '10.0.0.5' });
    let nextCalled = false;
    mw(blocked.req, blocked.res, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(blocked.getStatus(), 429);
    assert.ok(Number(blocked.getHeaders()['retry-after']) >= 1);
  });

  it('sets defensive security headers and includes expected 50mb body routes', () => {
    const mock = createMockReqRes({ remoteAddress: '127.0.0.1' });
    let calledNext = false;
    securityHeadersMiddleware(mock.req, mock.res, () => {
      calledNext = true;
    });
    assert.equal(calledNext, true);
    assert.equal(mock.getHeaders()['x-content-type-options'], 'nosniff');
    assert.equal(mock.getHeaders()['x-frame-options'], 'DENY');
    assert.equal(mock.getHeaders()['referrer-policy'], 'no-referrer');

    for (const route of [
      '/api/osint/doc-meta',
      '/api/osint/image-meta',
      '/api/projects/save',
      '/api/llm/generate',
      '/api/image/generate',
    ]) {
      assert.equal(LARGE_BODY_ROUTES.has(route), true);
    }
  });

  it('prevents server env API key fallback for custom and loopback baseUrls', () => {
    // Official default hosts match only their own env var
    assert.equal(isKnownDefaultProviderBaseUrl('https://api.openai.com/v1', 'OPENAI_API_KEY'), true);
    assert.equal(isKnownDefaultProviderBaseUrl('https://api.anthropic.com/v1', 'ANTHROPIC_API_KEY'), true);
    assert.equal(isKnownDefaultProviderBaseUrl('https://generativelanguage.googleapis.com/v1beta', 'GEMINI_API_KEY'), true);
    assert.equal(isKnownDefaultProviderBaseUrl('https://openrouter.ai/api/v1', 'OPENROUTER_API_KEY'), true);
    assert.equal(isKnownDefaultProviderBaseUrl('https://alice--vllm.modal.run/v1', 'MODAL_API_KEY'), true);

    // Cross-provider or spoofed domains rejected
    assert.equal(isKnownDefaultProviderBaseUrl('https://api.anthropic.com/v1', 'OPENAI_API_KEY'), false);
    assert.equal(isKnownDefaultProviderBaseUrl('https://evilmodal.run/v1', 'MODAL_API_KEY'), false);
    assert.equal(isKnownDefaultProviderBaseUrl('https://attacker.example.com/v1', 'OPENAI_API_KEY'), false);

    // Env fallback rules
    assert.equal(canFallbackToServerEnvKey('OPENAI_API_KEY', undefined), true);
    assert.equal(canFallbackToServerEnvKey('OPENAI_API_KEY', 'https://api.openai.com/v1'), true);
    assert.equal(canFallbackToServerEnvKey('OPENAI_API_KEY', 'http://localhost:11434/v1'), false);
    assert.equal(canFallbackToServerEnvKey('OPENAI_API_KEY', 'http://127.0.0.1:11434/v1'), false);
    assert.equal(canFallbackToServerEnvKey('OPENAI_API_KEY', 'https://attacker.example.com/v1'), false);
    assert.equal(canFallbackToServerEnvKey('MODAL_API_KEY', 'https://attacker.example.com/v1'), false);

    // Caller key enforcement for custom non-default, non-loopback baseUrls
    assert.equal(
      requiresCallerKeyForCustomBaseUrl({
        baseUrl: 'https://attacker.example.com/v1',
        providerOrEnvVar: 'OPENAI_API_KEY',
        requestApiKey: '',
      }),
      true,
    );
    assert.equal(
      requiresCallerKeyForCustomBaseUrl({
        baseUrl: 'https://attacker.example.com/v1',
        providerOrEnvVar: 'OPENAI_API_KEY',
        requestApiKey: 'sk-caller-own-key',
      }),
      false,
    );
    assert.equal(
      requiresCallerKeyForCustomBaseUrl({
        baseUrl: 'http://127.0.0.1:11434/v1',
        providerOrEnvVar: 'OPENAI_API_KEY',
        requestApiKey: '',
      }),
      false,
    );
    assert.equal(
      requiresCallerKeyForCustomBaseUrl({
        baseUrl: 'https://api.openai.com/v1',
        providerOrEnvVar: 'OPENAI_API_KEY',
        requestApiKey: '',
      }),
      false,
    );
  });
});
