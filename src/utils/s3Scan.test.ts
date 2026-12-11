import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildS3BucketUrl,
  buildS3PosturePrompt,
  evaluateS3HttpStatus,
  generateS3BucketPermutations,
  runBackendS3Scan,
  runS3BucketScan,
  S3_CLOUD_POSTURE_PROMPT,
  sanitizeS3Target,
} from './s3Scan';
import {
  createOsintNode,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';

describe('sanitizeS3Target, generateS3BucketPermutations & evaluateS3HttpStatus', () => {
  it('strips protocols, www., TLDs, and non-alphanumeric chars and generates 8 permutations', () => {
    const res1 = sanitizeS3Target('https://www.Netflix.com/browse');
    assert.equal(res1.valid, true);
    if (res1.valid) {
      assert.equal(res1.target, 'netflix');
      assert.deepEqual(generateS3BucketPermutations(res1.target), [
        'netflix',
        'netflix-dev',
        'netflix-prod',
        'netflix-backup',
        'netflix-assets',
        'netflix-media',
        'netflix-public',
        'netflix-data',
      ]);
    }

    const res2 = sanitizeS3Target('Acme-Corp.co.uk');
    assert.equal(res2.valid, true);
    if (res2.valid) {
      assert.equal(res2.target, 'acmecorp');
    }

    assert.equal(sanitizeS3Target('').valid, false);
    assert.equal(sanitizeS3Target('ab').valid, false);
    assert.equal(sanitizeS3Target('!!!').valid, false);
  });

  it('evaluates HTTP 200 as PUBLIC, 403 as PRIVATE, and 404/other as null', () => {
    assert.equal(evaluateS3HttpStatus(200), 'PUBLIC');
    assert.equal(evaluateS3HttpStatus(403), 'PRIVATE');
    assert.equal(evaluateS3HttpStatus(404), null);
    assert.equal(evaluateS3HttpStatus(500), null);
    assert.equal(
      buildS3BucketUrl('netflix-assets'),
      'https://netflix-assets.s3.amazonaws.com/',
    );
  });
});

describe('runS3BucketScan, buildS3PosturePrompt & runBackendS3Scan', () => {
  it('probes all permutations with HEAD + redirect: manual, sorts PUBLIC first, and ignores timeouts/404s', async () => {
    const methods: Array<string | undefined> = [];
    const redirects: Array<RequestRedirect | undefined> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      methods.push(init?.method);
      redirects.push(init?.redirect);
      const url = String(input);

      if (url === 'https://acme-public.s3.amazonaws.com/') {
        return new Response(null, { status: 200 });
      }
      if (url === 'https://acme-backup.s3.amazonaws.com/') {
        return new Response(null, { status: 403 });
      }
      if (url === 'https://acme-dev.s3.amazonaws.com/') {
        const err = new Error('aborted');
        err.name = 'AbortError';
        throw err;
      }
      return new Response(null, { status: 404 });
    };

    const { sanitizedTarget, buckets } = await runS3BucketScan({
      target: 'acme.com',
      timeoutMs: 200,
      fetchImpl: mockFetch,
    });

    assert.equal(sanitizedTarget, 'acme');
    assert.equal(methods.length, 8);
    assert.ok(methods.every((m) => m === 'HEAD'));
    assert.ok(redirects.every((r) => r === 'manual'));

    assert.equal(buckets.length, 2);
    assert.deepEqual(buckets[0], {
      bucketName: 'acme-public',
      url: 'https://acme-public.s3.amazonaws.com/',
      status: 'PUBLIC',
      httpStatus: 200,
    });
    assert.deepEqual(buckets[1], {
      bucketName: 'acme-backup',
      url: 'https://acme-backup.s3.amazonaws.com/',
      status: 'PRIVATE',
      httpStatus: 403,
    });
  });

  it('embeds exact cloud posture prompt and POSTs { target } to /api/osint/s3-scan', async () => {
    const findings = [
      {
        bucketName: 'acme-public',
        url: 'https://acme-public.s3.amazonaws.com/',
        status: 'PUBLIC' as const,
        httpStatus: 200,
      },
      {
        bucketName: 'acme-dev',
        url: 'https://acme-dev.s3.amazonaws.com/',
        status: 'PRIVATE' as const,
        httpStatus: 403,
      },
    ];

    const prompt = buildS3PosturePrompt({ target: 'acme', buckets: findings });
    assert.ok(prompt.includes(S3_CLOUD_POSTURE_PROMPT));
    assert.ok(prompt.includes('acme-public [PUBLIC'));
    assert.ok(prompt.includes('acme-dev [PRIVATE'));

    let capturedPath = '';
    let capturedBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      capturedPath = String(input);
      capturedBody = String(init?.body ?? '');
      return new Response(JSON.stringify(findings), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };

    const res = await runBackendS3Scan({
      target: 'acme.com',
      fetchImpl: mockFetch,
    });
    assert.equal(capturedPath, '/api/osint/s3-scan');
    assert.deepEqual(JSON.parse(capturedBody), { target: 'acme' });
    assert.equal(res.length, 2);
  });
});

describe('S3Node graph wiring', () => {
  it('allows DomainNode and TextNode to connect directly to S3Node', () => {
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
    const s3Node = createOsintNode({
      nodeType: 's3Node',
      index: 3,
      existingNodes: [domainNode, textNode],
    });
    const reportNode = createOsintNode({
      nodeType: 'reportNode',
      index: 4,
      existingNodes: [domainNode, textNode, s3Node],
    });

    const nodes = [domainNode, textNode, s3Node, reportNode];

    assert.equal(
      isValidOsintConnection(
        {
          source: domainNode.id,
          target: s3Node.id,
          sourceHandle: HANDLE_IDS.DOMAIN_OUT,
          targetHandle: HANDLE_IDS.S3_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: textNode.id,
          target: s3Node.id,
          sourceHandle: HANDLE_IDS.TEXT_OUT,
          targetHandle: HANDLE_IDS.S3_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: s3Node.id,
          target: reportNode.id,
          sourceHandle: HANDLE_IDS.S3_OUT,
          targetHandle: HANDLE_IDS.REPORT_IN,
        },
        nodes,
      ),
      true,
    );
  });
});
