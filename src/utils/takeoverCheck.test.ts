import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildTakeoverImpactPrompt,
  findUnclaimedFingerprint,
  matchVulnerableProvider,
  runBackendTakeoverCheck,
  runSubdomainTakeoverCheck,
  sanitizeSubdomainInput,
  TAKEOVER_IMPACT_ANALYSIS_PROMPT,
} from './takeoverCheck';
import {
  createOsintNode,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';

describe('sanitizeSubdomainInput, matchVulnerableProvider & findUnclaimedFingerprint', () => {
  it('normalizes public subdomains and rejects private/invalid hostnames', () => {
    const ok = sanitizeSubdomainInput('  https://Docs.Example.COM/page  ');
    assert.equal(ok.valid, true);
    if (ok.valid) {
      assert.equal(ok.subdomain, 'docs.example.com');
    }

    assert.equal(sanitizeSubdomainInput('').valid, false);
    assert.equal(sanitizeSubdomainInput('localhost').valid, false);
    assert.equal(sanitizeSubdomainInput('127.0.0.1').valid, false);
    assert.equal(sanitizeSubdomainInput('10.0.0.5').valid, false);
  });

  it('matches known vulnerable cloud CNAME providers and unclaimed body fingerprints', () => {
    const s3 = matchVulnerableProvider('old-assets.s3-website-us-east-1.amazonaws.com.');
    assert.equal(s3?.provider, 'AWS S3');
    assert.ok(
      findUnclaimedFingerprint(
        '<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>',
        s3!,
      )?.includes('NoSuchBucket'),
    );

    const gh = matchVulnerableProvider('orgname.github.io');
    assert.equal(gh?.provider, 'GitHub Pages');
    assert.ok(
      findUnclaimedFingerprint(
        '<html><body><h1>404</h1><p>There isn\'t a GitHub Pages site here.</p></body></html>',
        gh!,
      )?.includes("There isn't a GitHub Pages site here"),
    );

    const heroku = matchVulnerableProvider('legacy-app.herokuapp.com');
    assert.equal(heroku?.provider, 'Heroku');
    assert.ok(
      findUnclaimedFingerprint('<html><h2>No such app</h2></html>', heroku!)?.includes(
        'No such app',
      ),
    );

    assert.equal(matchVulnerableProvider('myshop.shops.myshopify.com')?.provider, 'Shopify');
    assert.equal(matchVulnerableProvider('portal.azurewebsites.net')?.provider, 'Azure App Service');
    assert.equal(matchVulnerableProvider('edge.customcdn.example.net'), null);
  });
});

describe('runSubdomainTakeoverCheck', () => {
  it('returns Not Vulnerable (No CNAME) and Not Vulnerable (NXDOMAIN) gracefully', async () => {
    const noCname = await runSubdomainTakeoverCheck({
      subdomain: 'www.example.com',
      resolveCname: async () => {
        const err = new Error('queryCname ENODATA');
        (err as Error & { code?: string }).code = 'ENODATA';
        throw err;
      },
    });
    assert.equal(noCname.isVulnerable, false);
    assert.equal(noCname.cname, null);
    assert.equal(noCname.statusMessage, 'Not Vulnerable (No CNAME)');

    const nxdomain = await runSubdomainTakeoverCheck({
      subdomain: 'ghost.example.com',
      resolveCname: async () => {
        const err = new Error('queryCname ENOTFOUND');
        (err as Error & { code?: string }).code = 'ENOTFOUND';
        throw err;
      },
    });
    assert.equal(nxdomain.isVulnerable, false);
    assert.equal(nxdomain.statusMessage, 'Not Vulnerable (NXDOMAIN)');
  });

  it('detects a dangling S3 CNAME with HTTP fallback when HTTPS fails', async () => {
    const probedUrls: string[] = [];
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      probedUrls.push(url);
      if (url.startsWith('https://')) {
        throw new Error('TLS handshake failed');
      }
      return new Response(
        '<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>',
        { status: 404, headers: { 'content-type': 'application/xml' } },
      );
    };

    const result = await runSubdomainTakeoverCheck({
      subdomain: 'legacy.example.com',
      resolveCname: async () => ['legacy-bucket.s3.amazonaws.com'],
      fetchImpl: mockFetch,
    });

    assert.deepEqual(probedUrls, [
      'https://legacy.example.com/',
      'http://legacy.example.com/',
    ]);
    assert.equal(result.isVulnerable, true);
    assert.equal(result.provider, 'AWS S3');
    assert.equal(result.cname, 'legacy-bucket.s3.amazonaws.com');
    assert.equal(result.statusMessage, 'VULNERABLE (DANGLING)');
    assert.ok(result.evidence.includes('NoSuchBucket'));
    assert.equal(result.httpStatus, 404);
  });

  it('marks claimed provider CNAME as SECURE and handles HTTP timeouts gracefully', async () => {
    const claimed = await runSubdomainTakeoverCheck({
      subdomain: 'docs.example.com',
      resolveCname: async () => ['example-org.github.io'],
      fetchImpl: async () =>
        new Response('<html><body><h1>Official Documentation</h1></body></html>', {
          status: 200,
        }),
    });

    assert.equal(claimed.isVulnerable, false);
    assert.equal(claimed.provider, 'GitHub Pages');
    assert.equal(claimed.statusMessage, 'SECURE (Claimed Service)');

    const timedOut = await runSubdomainTakeoverCheck({
      subdomain: 'slow.example.com',
      resolveCname: async () => ['slow-app.herokuapp.com'],
      timeoutMs: 50,
      fetchImpl: async () => {
        const err = new Error('aborted');
        err.name = 'AbortError';
        throw err;
      },
    });
    assert.equal(timedOut.isVulnerable, false);
    assert.equal(timedOut.provider, 'Heroku');
    assert.match(timedOut.statusMessage, /Timeout/i);
  });

  it('embeds exact impact analysis prompt and POSTs { subdomain } to /api/osint/subdomain-takeover', async () => {
    const sampleResult = {
      subdomain: 'legacy.example.com',
      cname: 'legacy-bucket.s3.amazonaws.com',
      provider: 'AWS S3',
      isVulnerable: true,
      statusMessage: 'VULNERABLE (DANGLING)',
      evidence: 'NoSuchBucket The specified bucket does not exist',
      httpStatus: 404,
    };

    const prompt = buildTakeoverImpactPrompt(sampleResult);
    assert.ok(prompt.includes(TAKEOVER_IMPACT_ANALYSIS_PROMPT));
    assert.ok(prompt.includes('legacy.example.com'));
    assert.ok(prompt.includes('AWS S3'));
    assert.ok(prompt.includes('NoSuchBucket'));

    let capturedPath = '';
    let capturedBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      capturedPath = String(input);
      capturedBody = String(init?.body ?? '');
      return new Response(JSON.stringify(sampleResult), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };

    const res = await runBackendTakeoverCheck({
      subdomain: 'legacy.example.com',
      fetchImpl: mockFetch,
    });
    assert.equal(capturedPath, '/api/osint/subdomain-takeover');
    assert.deepEqual(JSON.parse(capturedBody), {
      subdomain: 'legacy.example.com',
    });
    assert.equal(res.isVulnerable, true);
  });
});

describe('TakeoverNode graph wiring', () => {
  it('allows DomainNode and TextNode to connect directly to TakeoverNode', () => {
    const domainNode = createOsintNode({
      nodeType: 'domainNode',
      index: 1,
      existingNodes: [],
    });
    const textNode = createOsintNode({
      nodeType: 'textNode',
      index: 2,
      existingNodes: [domainNode],
    });
    const takeoverNode = createOsintNode({
      nodeType: 'takeoverNode',
      index: 3,
      existingNodes: [domainNode, textNode],
    });
    const reportNode = createOsintNode({
      nodeType: 'reportNode',
      index: 4,
      existingNodes: [domainNode, textNode, takeoverNode],
    });

    const nodes = [domainNode, textNode, takeoverNode, reportNode];

    assert.equal(
      isValidOsintConnection(
        {
          source: domainNode.id,
          target: takeoverNode.id,
          sourceHandle: HANDLE_IDS.DOMAIN_OUT,
          targetHandle: HANDLE_IDS.TAKEOVER_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: textNode.id,
          target: takeoverNode.id,
          sourceHandle: HANDLE_IDS.TEXT_OUT,
          targetHandle: HANDLE_IDS.TAKEOVER_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: takeoverNode.id,
          target: reportNode.id,
          sourceHandle: HANDLE_IDS.TAKEOVER_OUT,
          targetHandle: HANDLE_IDS.REPORT_IN,
        },
        nodes,
      ),
      true,
    );
  });
});
