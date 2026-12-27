import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  BDJOBS_EMPLOYMENT_PROMPT,
  BdjobsSearchError,
  buildBdjobsEmploymentPrompt,
  buildBdjobsSearchUrl,
  sanitizeBdjobsQuery,
} from './bdjobsIntel';
import {
  isCloudflareOrCaptchaHtml,
  parseBdjobsListingsHtml,
  runBdjobsSearch,
} from './bdjobsScraper';
import {
  createOsintNode,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';

const SAMPLE_BDJOBS_HTML = `
<!DOCTYPE html>
<html>
<body>
  <div class="sout-jobs-wrapper">
    <div class="job-title-text">
      <a href="jobdetails.asp?id=123456&fcatId=8">Senior Software Engineer (Node.js)</a>
    </div>
    <div class="comp-name-text">bKash Limited</div>
    <div class="locon-text-d">Dhaka</div>
    <div class="dead-text-d">Deadline: 25 Dec 2026</div>
  </div>
  <div class="norm-jobs-wrapper">
    <div class="job-title-text">
      <a href="https://jobs.bdjobs.com/jobdetails.asp?id=789012">Security Operations Analyst</a>
    </div>
    <div class="comp-name-text">Grameenphone Ltd.</div>
    <div class="locon-text-d">Bashundhara, Dhaka</div>
    <div class="dead-text-d">30 Dec 2026</div>
  </div>
</body>
</html>
`;

describe('bdjobsIntel sanitization, URL, & LLM prompt', () => {
  it('sanitizes queries and builds encoded BDJobs search URL', () => {
    assert.deepEqual(sanitizeBdjobsQuery('  bKash Limited  '), {
      valid: true,
      query: 'bKash Limited',
    });
    assert.equal(sanitizeBdjobsQuery('   ').valid, false);
    assert.equal(
      buildBdjobsSearchUrl('bKash Limited'),
      'https://jobs.bdjobs.com/jobsearch.asp?txtsearch=bKash%20Limited',
    );
  });

  it('embeds exact employment profiling prompt with job titles and companies', () => {
    const prompt = buildBdjobsEmploymentPrompt({
      query: 'bKash',
      listings: [
        {
          jobTitle: 'Senior Software Engineer (Node.js)',
          company: 'bKash Limited',
          location: 'Dhaka',
          deadline: '25 Dec 2026',
          url: 'https://jobs.bdjobs.com/jobdetails.asp?id=123456',
        },
      ],
    });
    assert.ok(prompt.includes(BDJOBS_EMPLOYMENT_PROMPT));
    assert.ok(prompt.includes('bKash Limited'));
    assert.ok(prompt.includes('Senior Software Engineer (Node.js)'));
  });
});

describe('bdjobsScraper cheerio parsing & WAF/timeout handling', () => {
  it('extracts jobTitle, company, location, deadline, and resolved URL from BDJobs HTML', () => {
    const listings = parseBdjobsListingsHtml(SAMPLE_BDJOBS_HTML);
    assert.equal(listings.length, 2);
    assert.equal(listings[0]?.jobTitle, 'Senior Software Engineer (Node.js)');
    assert.equal(listings[0]?.company, 'bKash Limited');
    assert.equal(listings[0]?.location, 'Dhaka');
    assert.equal(listings[0]?.deadline, '25 Dec 2026');
    assert.equal(
      listings[0]?.url,
      'https://jobs.bdjobs.com/jobdetails.asp?id=123456&fcatId=8',
    );
    assert.equal(listings[1]?.jobTitle, 'Security Operations Analyst');
    assert.equal(listings[1]?.company, 'Grameenphone Ltd.');
    assert.equal(listings[1]?.location, 'Bashundhara, Dhaka');
    assert.equal(listings[1]?.deadline, '30 Dec 2026');
  });

  it('caps at 10 results and returns [] on empty HTML', () => {
    const many = Array.from({ length: 14 }, (_, i) => `
      <div class="norm-jobs-wrapper">
        <div class="job-title-text"><a href="jobdetails.asp?id=${i}">Role ${i}</a></div>
        <div class="comp-name-text">Org ${i}</div>
        <div class="locon-text-d">Dhaka</div>
        <div class="dead-text-d">31 Dec 2026</div>
      </div>
    `).join('\n');
    assert.equal(parseBdjobsListingsHtml(many).length, 10);
    assert.deepEqual(parseBdjobsListingsHtml(''), []);
  });

  it('detects Cloudflare/CAPTCHA challenges and handles HTTP 403 and timeouts cleanly', async () => {
    assert.equal(
      isCloudflareOrCaptchaHtml('<title>Just a moment...</title><div class="cf-turnstile"></div>'),
      true,
    );

    const ok = await runBdjobsSearch({
      query: 'bKash',
      axiosGet: async () => ({ status: 200, data: SAMPLE_BDJOBS_HTML }),
    });
    assert.equal(ok.length, 2);

    await assert.rejects(
      () =>
        runBdjobsSearch({
          query: 'bKash',
          axiosGet: async () => ({ status: 403, data: 'Cloudflare Blocked' }),
        }),
      (err: unknown) =>
        err instanceof BdjobsSearchError &&
        err.status === 403 &&
        err.code === 'BDJOBS_WAF_BLOCKED',
    );

    await assert.rejects(
      () =>
        runBdjobsSearch({
          query: 'bKash',
          axiosGet: async () => ({
            status: 200,
            data: '<html><head><title>Attention Required! | Cloudflare</title></head></html>',
          }),
        }),
      (err: unknown) =>
        err instanceof BdjobsSearchError &&
        err.status === 403 &&
        err.code === 'BDJOBS_WAF_BLOCKED',
    );

    await assert.rejects(
      () =>
        runBdjobsSearch({
          query: 'bKash',
          axiosGet: async () => {
            throw Object.assign(new Error('timeout of 10000ms exceeded'), {
              code: 'ECONNABORTED',
            });
          },
        }),
      (err: unknown) =>
        err instanceof BdjobsSearchError &&
        err.status === 504 &&
        err.code === 'BDJOBS_TIMEOUT',
    );

    await assert.rejects(
      () =>
        runBdjobsSearch({
          query: 'bKash',
          axiosGet: async () => ({ status: 404, data: 'Not Found' }),
        }),
      (err: unknown) =>
        err instanceof BdjobsSearchError &&
        err.status === 502 &&
        err.code === 'UPSTREAM_MOVED',
    );

    await assert.rejects(
      () =>
        runBdjobsSearch({
          query: 'bKash',
          axiosGet: async () => ({ status: 500, data: 'Server Error' }),
        }),
      (err: unknown) =>
        err instanceof BdjobsSearchError &&
        err.status === 502 &&
        err.code === 'UPSTREAM_MOVED',
    );
  });
});

describe('BdjobsNode graph connections', () => {
  it('allows TextNode, IdentityNode, and EmailNode to connect to BdjobsNode', () => {
    const textNode = createOsintNode({ nodeType: 'textNode', index: 1, existingNodes: [] });
    const identityNode = createOsintNode({ nodeType: 'identityNode', index: 2, existingNodes: [] });
    const emailNode = createOsintNode({ nodeType: 'emailNode', index: 3, existingNodes: [] });
    const bdjobsNode = createOsintNode({ nodeType: 'bdjobsNode', index: 4, existingNodes: [] });
    const nodes = [textNode, identityNode, emailNode, bdjobsNode];

    assert.equal(
      isValidOsintConnection(
        {
          source: textNode.id,
          sourceHandle: HANDLE_IDS.TEXT_OUT,
          target: bdjobsNode.id,
          targetHandle: HANDLE_IDS.BDJOBS_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: identityNode.id,
          sourceHandle: HANDLE_IDS.IDENTITY_OUT,
          target: bdjobsNode.id,
          targetHandle: HANDLE_IDS.BDJOBS_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: emailNode.id,
          sourceHandle: HANDLE_IDS.EMAIL_OUT,
          target: bdjobsNode.id,
          targetHandle: HANDLE_IDS.BDJOBS_IN,
        },
        nodes,
      ),
      true,
    );
  });
});
