import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  safeFetch,
  SafeFetchError,
  validateSafeFetchUrl,
} from './safeFetch';

describe('safeFetch SSRF protection & streaming limits', () => {
  it('rejects non-http(s) schemes, embedded credentials, and private/loopback hosts by default', () => {
    assert.throws(() => validateSafeFetchUrl('file:///etc/passwd'), {
      code: 'INVALID_URL',
    });
    assert.throws(() => validateSafeFetchUrl('javascript:alert(1)'), {
      code: 'INVALID_URL',
    });
    assert.throws(() => validateSafeFetchUrl('https://user:pass@example.com/a'), {
      code: 'INVALID_URL',
    });
    assert.throws(() => validateSafeFetchUrl('http://127.0.0.1:3000/api/sync/pin'), {
      code: 'SSRF_BLOCKED',
    });
    assert.throws(() => validateSafeFetchUrl('http://localhost:11434/api/tags'), {
      code: 'SSRF_BLOCKED',
    });
    assert.throws(() => validateSafeFetchUrl('http://169.254.169.254/latest/meta-data/'), {
      code: 'SSRF_BLOCKED',
    });
    assert.throws(() => validateSafeFetchUrl('http://10.0.0.1/admin'), {
      code: 'SSRF_BLOCKED',
    });
    assert.throws(() => validateSafeFetchUrl('http://[::1]:3000/'), {
      code: 'SSRF_BLOCKED',
    });
  });

  it('allows loopback ONLY when allowLoopback is true while still blocking cloud metadata & private LAN IPs', () => {
    const okLoopback = validateSafeFetchUrl('http://127.0.0.1:11434/api/tags', true);
    assert.equal(okLoopback.hostname, '127.0.0.1');
    const okLocalhost = validateSafeFetchUrl('http://localhost:11434/api/tags', true);
    assert.equal(okLocalhost.hostname, 'localhost');

    assert.throws(
      () => validateSafeFetchUrl('http://169.254.169.254/latest/meta-data/', true),
      { code: 'SSRF_BLOCKED' },
    );
    assert.throws(() => validateSafeFetchUrl('http://192.168.1.1/', true), {
      code: 'SSRF_BLOCKED',
    });
  });

  it('blocks hostnames whose DNS lookup resolves to private, loopback, or link-local IPs', async () => {
    let fetchCalled = false;
    await assert.rejects(
      () =>
        safeFetch('https://rebind.example.com/image.png', {
          dnsLookup: async () => [{ address: '169.254.169.254', family: 4 }],
          fetchImpl: async () => {
            fetchCalled = true;
            return new Response('nope');
          },
        }),
      (err: unknown) => {
        assert.ok(err instanceof SafeFetchError);
        assert.equal(err.code, 'SSRF_BLOCKED');
        assert.equal(err.status, 400);
        return true;
      },
    );
    assert.equal(fetchCalled, false);
  });

  it('follows safe relative/absolute redirects manually and blocks redirects to internal hosts', async () => {
    const seenUrls: string[] = [];
    const res = await safeFetch('https://public.example.com/start', {
      dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchImpl: async (input) => {
        const u = String(input);
        seenUrls.push(u);
        if (u === 'https://public.example.com/start') {
          return new Response(null, {
            status: 302,
            headers: { location: '/final.txt' },
          });
        }
        return new Response('ok-body', { status: 200 });
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.url, 'https://public.example.com/final.txt');
    assert.equal(await res.text(), 'ok-body');
    assert.deepEqual(seenUrls, [
      'https://public.example.com/start',
      'https://public.example.com/final.txt',
    ]);

    // Redirect to loopback must be blocked before making the second request
    let hitInternal = false;
    await assert.rejects(
      () =>
        safeFetch('https://public.example.com/bounce', {
          dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
          fetchImpl: async (input) => {
            const u = String(input);
            if (u.includes('127.0.0.1')) {
              hitInternal = true;
              return new Response('secret');
            }
            return new Response(null, {
              status: 302,
              headers: { location: 'http://127.0.0.1:3000/api/sync/pin' },
            });
          },
        }),
      (err: unknown) => {
        assert.ok(err instanceof SafeFetchError);
        assert.equal(err.code, 'SSRF_BLOCKED');
        return true;
      },
    );
    assert.equal(hitInternal, false);
  });

  it('enforces maxRedirects (5 hops) and streaming maxBytes cap', async () => {
    await assert.rejects(
      () =>
        safeFetch('https://loop.example.com/0', {
          dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
          fetchImpl: async (input) => {
            const n = Number(new URL(String(input)).pathname.slice(1));
            return new Response(null, {
              status: 302,
              headers: { location: `/${n + 1}` },
            });
          },
        }),
      (err: unknown) => {
        assert.ok(err instanceof SafeFetchError);
        assert.equal(err.code, 'TOO_MANY_REDIRECTS');
        return true;
      },
    );

    // Streaming body exceeding maxBytes (without Content-Length) must abort and throw 413
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(600));
        controller.enqueue(new Uint8Array(600));
        controller.close();
      },
    });
    await assert.rejects(
      () =>
        safeFetch('https://public.example.com/stream', {
          maxBytes: 1024,
          dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
          fetchImpl: async () => new Response(stream, { status: 200 }),
        }),
      (err: unknown) => {
        assert.ok(err instanceof SafeFetchError);
        assert.equal(err.code, 'RESPONSE_TOO_LARGE');
        assert.equal(err.status, 413);
        return true;
      },
    );
  });
});
