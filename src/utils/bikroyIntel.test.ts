import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  BIKROY_SELLER_PROMPT,
  BikroySearchError,
  buildBikroySearchUrl,
  buildBikroySellerPrompt,
  sanitizeBikroyQuery,
} from './bikroyIntel';
import { parseBikroyListingsHtml, runBikroySearch } from './bikroyScraper';
import {
  createOsintNode,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';

const SAMPLE_BIKROY_HTML = `
<!DOCTYPE html>
<html>
<body>
  <ul class="list--3NxGO">
    <li class="normal-ad--2Y_0a normal-ad">
      <a class="card-link--3ssYv" href="/en/ad/iphone-14-pro-dhaka-12345">
        <div class="normal-ad--content">
          <h2 class="heading--2eONR">iPhone 14 Pro 256GB Used</h2>
          <div class="description--2-ez3">Dhanmondi, Dhaka</div>
          <div class="price--3SnqI">Tk 98,000</div>
          <div class="member-badge--1x">Verified Member</div>
        </div>
      </a>
    </li>
    <li class="normal-ad--2Y_0a normal-ad">
      <a class="card-link--3ssYv" href="/en/ad/macbook-air-m2-dhaka-67890">
        <div class="normal-ad--content">
          <h2 class="heading--2eONR">MacBook Air M2 16GB</h2>
          <div class="description--2-ez3">Uttara, Dhaka</div>
          <div class="price--3SnqI">Tk 125,000</div>
        </div>
      </a>
    </li>
  </ul>
</body>
</html>
`;

describe('bikroyIntel sanitization, URL, & LLM prompt', () => {
  it('sanitizes phone numbers and names and constructs encoded Bikroy URLs', () => {
    assert.deepEqual(sanitizeBikroyQuery('  01711-000000  '), {
      valid: true,
      query: '01711-000000',
    });
    assert.equal(sanitizeBikroyQuery('   ').valid, false);
    assert.equal(
      buildBikroySearchUrl('01711 000000'),
      'https://bikroy.com/en/ads/bangladesh?query=01711%20000000',
    );
  });

  it('embeds the exact requested seller profiling prompt', () => {
    const prompt = buildBikroySellerPrompt({
      query: '01711000000',
      listings: [
        {
          title: 'iPhone 14 Pro 256GB Used',
          url: 'https://bikroy.com/en/ad/iphone-14-pro-dhaka-12345',
          price: 'Tk 98,000',
          location: 'Dhanmondi, Dhaka',
        },
      ],
    });
    assert.ok(prompt.includes(BIKROY_SELLER_PROMPT));
    assert.ok(prompt.includes('Dhanmondi, Dhaka'));
    assert.ok(prompt.includes('iPhone 14 Pro 256GB Used'));
  });
});

describe('bikroyScraper cheerio parsing & error handling', () => {
  it('extracts title, resolved URL, price, location, and seller from Bikroy HTML', () => {
    const listings = parseBikroyListingsHtml(SAMPLE_BIKROY_HTML);
    assert.equal(listings.length, 2);
    assert.equal(listings[0]?.title, 'iPhone 14 Pro 256GB Used');
    assert.equal(
      listings[0]?.url,
      'https://bikroy.com/en/ad/iphone-14-pro-dhaka-12345',
    );
    assert.equal(listings[0]?.price, 'Tk 98,000');
    assert.equal(listings[0]?.location, 'Dhanmondi, Dhaka');
    assert.equal(listings[0]?.seller, 'Verified Member');
    assert.equal(listings[1]?.title, 'MacBook Air M2 16GB');
    assert.equal(listings[1]?.location, 'Uttara, Dhaka');
  });

  it('caps listings at 10, deduplicates URLs, and handles empty HTML gracefully', () => {
    const manyItems = Array.from({ length: 14 }, (_, i) => `
      <li class="normal-ad">
        <a href="/en/ad/item-${i}">
          <div class="normal-ad--content">
            <h2>Listing ${i}</h2>
            <div class="price">Tk ${1000 + i}</div>
            <div class="location">Mirpur, Dhaka</div>
          </div>
        </a>
      </li>
    `).join('\n');
    const listings = parseBikroyListingsHtml(`<ul>${manyItems}</ul>`);
    assert.equal(listings.length, 10);
    assert.deepEqual(parseBikroyListingsHtml(''), []);
    assert.deepEqual(parseBikroyListingsHtml('<html><body>No ads</body></html>'), []);
  });

  it('handles 200 HTML, HTTP 403 scraper block, and timeout errors in runBikroySearch', async () => {
    const okListings = await runBikroySearch({
      query: '01711000000',
      axiosGet: async () => ({ status: 200, data: SAMPLE_BIKROY_HTML }),
    });
    assert.equal(okListings.length, 2);

    await assert.rejects(
      () =>
        runBikroySearch({
          query: '01711000000',
          axiosGet: async () => ({ status: 403, data: 'Forbidden' }),
        }),
      (err: unknown) =>
        err instanceof BikroySearchError &&
        err.status === 403 &&
        err.code === 'BIKROY_BLOCKED',
    );

    await assert.rejects(
      () =>
        runBikroySearch({
          query: '01711000000',
          axiosGet: async () => {
            const timeoutErr = Object.assign(new Error('timeout of 10000ms exceeded'), {
              code: 'ECONNABORTED',
            });
            throw timeoutErr;
          },
        }),
      (err: unknown) =>
        err instanceof BikroySearchError &&
        err.status === 504 &&
        err.code === 'BIKROY_TIMEOUT',
    );

    for (const status of [403, 200]) {
      await assert.rejects(
        () =>
          runBikroySearch({
            query: 'iphone',
            axiosGet: async () => ({
              status,
              data: '<!DOCTYPE html><html><head><title>Just a moment...</title></head></html>',
            }),
          }),
        (err: unknown) =>
          err instanceof BikroySearchError &&
          err.status === 403 &&
          err.code === 'WAF_BLOCKED',
      );
    }
  });
});

describe('BikroyNode graph connections', () => {
  it('allows TextNode, PhoneNode, and IdentityNode to connect to BikroyNode', () => {
    const textNode = createOsintNode({ nodeType: 'textNode', index: 1, existingNodes: [] });
    const phoneNode = createOsintNode({ nodeType: 'phoneNode', index: 2, existingNodes: [] });
    const identityNode = createOsintNode({ nodeType: 'identityNode', index: 3, existingNodes: [] });
    const bikroyNode = createOsintNode({ nodeType: 'bikroyNode', index: 4, existingNodes: [] });
    const nodes = [textNode, phoneNode, identityNode, bikroyNode];

    assert.equal(
      isValidOsintConnection(
        {
          source: textNode.id,
          sourceHandle: HANDLE_IDS.TEXT_OUT,
          target: bikroyNode.id,
          targetHandle: HANDLE_IDS.BIKROY_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: phoneNode.id,
          sourceHandle: HANDLE_IDS.PHONE_OUT,
          target: bikroyNode.id,
          targetHandle: HANDLE_IDS.BIKROY_IN,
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
          target: bikroyNode.id,
          targetHandle: HANDLE_IDS.BIKROY_IN,
        },
        nodes,
      ),
      true,
    );
  });
});
