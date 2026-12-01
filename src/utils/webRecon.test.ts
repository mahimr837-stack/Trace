import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildWebArchitecturePrompt,
  detectTechnologies,
  extractHtmlMeta,
  isPrivateOrReservedIp,
  runBackendWebRecon,
  runWebRecon,
  sanitizeWebReconUrl,
  WebReconError,
} from './webRecon';

describe('sanitizeWebReconUrl & SSRF protection', () => {
  it('accepts valid public URLs and auto-prefixes https:// for bare domains', () => {
    const bare = sanitizeWebReconUrl('example.com/docs');
    assert.equal(bare.valid, true);
    assert.equal(bare.normalized, 'https://example.com/docs');
    assert.equal(bare.hostname, 'example.com');

    const full = sanitizeWebReconUrl('http://1.1.1.1/');
    assert.equal(full.valid, true);
    assert.equal(full.normalized, 'http://1.1.1.1/');
  });

  it('rejects non-http(s) schemes, embedded credentials, and private/SSRF targets', () => {
    const blockedCases = [
      '',
      'file:///etc/passwd',
      'ftp://example.com',
      'javascript:alert(1)',
      'https://admin:secret@example.com',
      'http://localhost:3000',
      'http://sub.localhost',
      'http://127.0.0.1:8080',
      'http://10.0.0.5',
      'http://172.16.12.1',
      'http://192.168.1.1',
      'http://169.254.169.254/latest/meta-data/',
      'http://0.0.0.0',
      'http://[::1]:3000',
      'http://[fd12:3456::1]',
      'http://[fe80::1]',
      'http://metadata.google.internal',
      'http://printer.local',
    ];
    for (const target of blockedCases) {
      assert.equal(
        sanitizeWebReconUrl(target).valid,
        false,
        `Expected "${target}" to be rejected`,
      );
    }
  });

  it('identifies private IPv4 and IPv6 addresses accurately', () => {
    assert.equal(isPrivateOrReservedIp('127.0.0.1'), true);
    assert.equal(isPrivateOrReservedIp('10.20.30.40'), true);
    assert.equal(isPrivateOrReservedIp('172.31.255.254'), true);
    assert.equal(isPrivateOrReservedIp('192.168.0.1'), true);
    assert.equal(isPrivateOrReservedIp('169.254.169.254'), true);
    assert.equal(isPrivateOrReservedIp('::ffff:127.0.0.1'), true);
    assert.equal(isPrivateOrReservedIp('::1'), true);
    assert.equal(isPrivateOrReservedIp('8.8.8.8'), false);
    assert.equal(isPrivateOrReservedIp('93.184.216.34'), false);
  });
});

describe('extractHtmlMeta', () => {
  it('extracts decoded title and meta description regardless of attribute order', () => {
    const html = `<!doctype html>
      <html>
        <head>
          <title>Acme &amp; Co — Portal</title>
          <meta content="Enterprise &quot;cloud&quot; intelligence platform." name="description" />
        </head>
        <body></body>
      </html>`;
    assert.deepEqual(extractHtmlMeta(html), {
      title: 'Acme & Co — Portal',
      description: 'Enterprise "cloud" intelligence platform.',
    });
  });

  it('falls back to og:description when standard meta description is absent', () => {
    const html = `<head><title>Test</title><meta property="og:description" content="OG summary" /></head>`;
    assert.deepEqual(extractHtmlMeta(html), {
      title: 'Test',
      description: 'OG summary',
    });
  });
});

describe('detectTechnologies', () => {
  it('detects CMS, Frameworks, Hosting/CDN, and Analytics signatures', () => {
    const headers = {
      server: 'cloudflare',
      'cf-ray': '8a1b2c3d4e5f-SJC',
      'x-vercel-id': 'sfo1::abc123',
      'x-amz-cf-id': 'cloudfront-trace',
      'x-powered-by': 'Next.js',
    };
    const html = `
      <html ng-version="17.2.0">
        <head>
          <link rel="stylesheet" href="/wp-content/themes/custom/style.css" />
          <script>window.gtag('config', 'G-ABC1234567'); fbq('init', '123');</script>
        </head>
        <body>
          <div id="root" data-v-8a2b1c3d>_reactRoot</div>
        </body>
      </html>`;

    const techs = detectTechnologies(headers, html);
    const names = new Set(techs.map((t) => t.name));

    for (const expected of [
      'WordPress',
      'React',
      'Next.js',
      'Vue.js',
      'Angular',
      'Cloudflare',
      'AWS',
      'Vercel',
      'Google Analytics',
      'Facebook Pixel',
    ]) {
      assert.ok(names.has(expected), `Expected to detect ${expected}`);
    }
  });

  it('detects Drupal and Joomla CMS signatures', () => {
    const drupal = detectTechnologies(
      { 'x-generator': 'Drupal 10' },
      '<script src="/sites/default/files/drupal.js"></script>',
    );
    assert.ok(drupal.some((t) => t.name === 'Drupal' && t.category === 'CMS'));

    const joomla = detectTechnologies(
      {},
      '<meta name="generator" content="Joomla! - Open Source Content Management" />',
    );
    assert.ok(joomla.some((t) => t.name === 'Joomla' && t.category === 'CMS'));
  });
});

describe('runWebRecon', () => {
  it('blocks DNS rebinding to private IPs and unsafe redirects', async () => {
    await assert.rejects(
      () =>
        runWebRecon({
          url: 'https://internal.example.com',
          dnsLookup: async () => [{ address: '10.0.0.42', family: 4 }],
          fetchImpl: async () => new Response('should never run'),
        }),
      (err: unknown) =>
        err instanceof WebReconError &&
        err.status === 400 &&
        err.code === 'SSRF_BLOCKED',
    );

    await assert.rejects(
      () =>
        runWebRecon({
          url: 'https://redirect.example.com',
          dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
          fetchImpl: async () =>
            new Response(null, {
              status: 302,
              headers: { Location: 'http://127.0.0.1:3000/secret' },
            }),
        }),
      (err: unknown) =>
        err instanceof WebReconError &&
        err.status === 400 &&
        err.code === 'SSRF_BLOCKED',
    );
  });

  it('handles non-HTML responses gracefully and captures header signatures', async () => {
    const res = await runWebRecon({
      url: 'https://api.example.com/v1/status',
      dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchImpl: async () =>
        new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            Server: 'cloudflare',
            'CF-Ray': '12345-LAX',
          },
        }),
    });

    assert.equal(res.status, 200);
    assert.equal(res.meta.title, null);
    assert.equal(res.meta.description, null);
    assert.ok(res.technologies.some((t) => t.name === 'Cloudflare'));
  });

  it('throws 504 UPSTREAM_TIMEOUT when target fetch aborts', async () => {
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
        runWebRecon({
          url: 'https://slow.example.com',
          dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
          fetchImpl: hangingFetch,
          timeoutMs: 30,
        }),
      (err: unknown) =>
        err instanceof WebReconError &&
        err.status === 504 &&
        err.code === 'UPSTREAM_TIMEOUT',
    );
  });
});

describe('buildWebArchitecturePrompt & runBackendWebRecon', () => {
  it('embeds exact prompt, detected stack, and missing security headers', () => {
    const prompt = buildWebArchitecturePrompt({
      url: 'https://example.com/',
      status: 200,
      headers: { server: 'nginx', 'x-powered-by': 'PHP/7.4' },
      technologies: [
        { name: 'WordPress', category: 'CMS' },
        { name: 'Nginx', category: 'Server' },
      ],
      meta: { title: 'Example', description: 'Demo site' },
    });

    assert.ok(
      prompt.includes(
        "Based on this tech stack and HTTP headers, infer the organization's technical maturity, likely hosting environment, and potential security posture. Highlight any outdated technologies or missing security headers (e.g., CSP, HSTS).",
      ),
    );
    assert.ok(prompt.includes('WordPress [CMS]'));
    assert.ok(prompt.includes('content-security-policy'));
    assert.ok(prompt.includes('strict-transport-security'));
  });

  it('POSTs { url } to /api/osint/web-recon', async () => {
    let capturedUrl = '';
    let capturedBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      capturedBody = String(init?.body ?? '');
      return new Response(
        JSON.stringify({
          url: 'https://example.com/',
          status: 200,
          headers: { server: 'cloudflare' },
          technologies: [{ name: 'Cloudflare', category: 'Hosting/CDN' }],
          meta: { title: 'Example Domain', description: null },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const res = await runBackendWebRecon({
      url: 'https://example.com',
      fetchImpl: mockFetch,
    });
    assert.equal(capturedUrl, '/api/osint/web-recon');
    assert.deepEqual(JSON.parse(capturedBody), { url: 'https://example.com' });
    assert.equal(res.meta.title, 'Example Domain');
  });
});
