import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  countExtractedEntities,
  inferCryptoNetwork,
  MAX_TEXT_EXTRACT_BYTES,
  resolveEntityForTargetKind,
  runBackendTextExtract,
  TextExtractError,
} from './textExtract';
import { extractEntitiesFromText } from './textExtractParser';
import {
  createOsintNode,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';

describe('extractEntitiesFromText', () => {
  it('extracts and deduplicates mixed emails, IPv4/IPv6, domains, URLs, BTC/ETH wallets, and phone numbers', () => {
    const sample = `
      Incident Brief #402
      Reported by Alice.Smith+osint@Example-Corp.org (cc: alice.smith+osint@example-corp.org).
      Malicious beacon observed at https://c2.bad-actor.io/api/v1/check?id=99, and mirrored on http://198.51.100.42:8080/drop.
      Secondary infrastructure: resolver.shadow-net.net, IPv4 8.8.8.8 (dup 8.8.8.8) and IPv6 2001:4860:4860::8888.
      Ignore timestamps like 12:34:56 and local attachments like report.pdf or dump.json.
      Ransom wallets: BTC 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa, P2SH 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy,
      ETH 0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe (dup 0xDE0B295669A9FD93D5F28D9EC85E40F4CB697BAE).
      Suspect contacts: +1 (415) 555-2671, +44 7400 123456, and duplicate 415-555-2671.
    `;

    const res = extractEntitiesFromText(sample);

    assert.deepEqual(res.emails, ['alice.smith+osint@example-corp.org']);
    assert.ok(res.ips.includes('198.51.100.42'));
    assert.ok(res.ips.includes('8.8.8.8'));
    assert.ok(res.ips.includes('2001:4860:4860::8888'));
    assert.equal(
      res.ips.filter((ip) => ip === '8.8.8.8').length,
      1,
      'IPv4 should be deduplicated',
    );
    assert.ok(!res.ips.includes('12:34:56'), 'timestamps must not match IPv6');

    assert.deepEqual(res.urls, [
      'https://c2.bad-actor.io/api/v1/check?id=99',
      'http://198.51.100.42:8080/drop',
    ]);

    assert.ok(res.domains.includes('c2.bad-actor.io'));
    assert.ok(res.domains.includes('example-corp.org'));
    assert.ok(res.domains.includes('resolver.shadow-net.net'));
    assert.ok(!res.domains.includes('report.pdf'), 'filenames must not match domains');
    assert.ok(!res.domains.includes('dump.json'), 'json filenames must not match domains');

    assert.deepEqual(res.cryptos, [
      '0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe',
      '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
      '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy',
    ]);

    assert.deepEqual(res.phones, ['+14155552671', '+447400123456']);
    assert.ok(countExtractedEntities(res) >= 12);
  });

  it('rejects empty text with 400 and payloads over 50KB with 413', () => {
    assert.throws(
      () => extractEntitiesFromText('   '),
      (err: unknown) =>
        err instanceof TextExtractError &&
        err.status === 400 &&
        err.code === 'EMPTY_TEXT',
    );

    const oversized = 'x'.repeat(MAX_TEXT_EXTRACT_BYTES + 1);
    assert.throws(
      () => extractEntitiesFromText(oversized),
      (err: unknown) =>
        err instanceof TextExtractError &&
        err.status === 413 &&
        err.code === 'TEXT_TOO_LARGE',
    );
  });
});

describe('resolveEntityForTargetKind & inferCryptoNetwork', () => {
  const extracted = {
    emails: ['first@example.com', 'second@example.com'],
    ips: ['8.8.8.8', '1.1.1.1'],
    domains: ['alpha.example.com', 'beta.example.com'],
    urls: ['https://gamma.example.com/path'],
    cryptos: [
      '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
      '0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe',
    ],
    phones: ['+14155552671', '+447400123456'],
  };

  it('defaults to the first entity of the matching category', () => {
    assert.deepEqual(
      resolveEntityForTargetKind({ extracted, targetKind: 'identity' }),
      { kind: 'identity', value: 'first@example.com', identityType: 'email' },
    );
    assert.deepEqual(
      resolveEntityForTargetKind({ extracted, targetKind: 'domain' }),
      { kind: 'domain', value: 'alpha.example.com' },
    );
    assert.deepEqual(
      resolveEntityForTargetKind({ extracted, targetKind: 'ipIntel' }),
      { kind: 'ipIntel', value: '8.8.8.8' },
    );
    assert.deepEqual(
      resolveEntityForTargetKind({ extracted, targetKind: 'crypto' }),
      {
        kind: 'crypto',
        value: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
        cryptoNetwork: 'bitcoin',
      },
    );
    assert.deepEqual(
      resolveEntityForTargetKind({ extracted, targetKind: 'phone' }),
      { kind: 'phone', value: '+14155552671' },
    );
  });

  it('prefers the user-selected pill entity when present and infers Ethereum network', () => {
    const selectedByCategory = {
      ips: '1.1.1.1',
      cryptos: '0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe',
    };
    assert.deepEqual(
      resolveEntityForTargetKind({
        extracted,
        selectedByCategory,
        targetKind: 'ipIntel',
      }),
      { kind: 'ipIntel', value: '1.1.1.1' },
    );
    assert.deepEqual(
      resolveEntityForTargetKind({
        extracted,
        selectedByCategory,
        targetKind: 'crypto',
      }),
      {
        kind: 'crypto',
        value: '0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe',
        cryptoNetwork: 'ethereum',
      },
    );
    assert.equal(
      inferCryptoNetwork('0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe'),
      'ethereum',
    );
    assert.equal(
      inferCryptoNetwork('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'),
      'bitcoin',
    );
  });
});

describe('TextNode graph wiring (TEXT_OUT)', () => {
  it('allows TEXT_OUT connections to Identity, Domain, IpIntel, Crypto, and Phone nodes only', () => {
    const textNode = createOsintNode({ nodeType: 'textNode', index: 1, existingNodes: [] });
    const identityNode = createOsintNode({ nodeType: 'identityNode', index: 2, existingNodes: [textNode] });
    const domainNode = createOsintNode({ nodeType: 'domainNode', index: 3, existingNodes: [textNode] });
    const ipNode = createOsintNode({ nodeType: 'ipIntelNode', index: 4, existingNodes: [textNode] });
    const cryptoNode = createOsintNode({ nodeType: 'cryptoNode', index: 5, existingNodes: [textNode] });
    const phoneNode = createOsintNode({ nodeType: 'phoneNode', index: 6, existingNodes: [textNode] });
    const imageNode = createOsintNode({ nodeType: 'imageNode', index: 7, existingNodes: [textNode] });

    const nodes = [
      textNode,
      identityNode,
      domainNode,
      ipNode,
      cryptoNode,
      phoneNode,
      imageNode,
    ];

    assert.equal(
      isValidOsintConnection(
        {
          source: textNode.id,
          sourceHandle: HANDLE_IDS.TEXT_OUT,
          target: identityNode.id,
          targetHandle: HANDLE_IDS.IDENTITY_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: textNode.id,
          sourceHandle: HANDLE_IDS.TEXT_OUT,
          target: domainNode.id,
          targetHandle: HANDLE_IDS.DOMAIN_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: textNode.id,
          sourceHandle: HANDLE_IDS.TEXT_OUT,
          target: ipNode.id,
          targetHandle: HANDLE_IDS.IP_INTEL_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: textNode.id,
          sourceHandle: HANDLE_IDS.TEXT_OUT,
          target: cryptoNode.id,
          targetHandle: HANDLE_IDS.CRYPTO_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: textNode.id,
          sourceHandle: HANDLE_IDS.TEXT_OUT,
          target: phoneNode.id,
          targetHandle: HANDLE_IDS.PHONE_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: textNode.id,
          sourceHandle: HANDLE_IDS.TEXT_OUT,
          target: imageNode.id,
          targetHandle: HANDLE_IDS.IMAGE_LEFT_IN,
        },
        nodes,
      ),
      false,
    );
  });
});

describe('runBackendTextExtract', () => {
  it('POSTs raw text to /api/osint/text-extract and returns entity groups', async () => {
    let sentUrl = '';
    let sentBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      sentUrl = String(input);
      sentBody = String(init?.body ?? '');
      return new Response(
        JSON.stringify({
          emails: ['a@b.com'],
          ips: ['8.8.8.8'],
          domains: ['b.com'],
          urls: [],
          cryptos: [],
          phones: [],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const out = await runBackendTextExtract({
      text: 'a@b.com 8.8.8.8',
      fetchImpl: mockFetch,
    });
    assert.equal(sentUrl, '/api/osint/text-extract');
    assert.deepEqual(JSON.parse(sentBody), { text: 'a@b.com 8.8.8.8' });
    assert.deepEqual(out.emails, ['a@b.com']);
    assert.deepEqual(out.ips, ['8.8.8.8']);
  });
});
