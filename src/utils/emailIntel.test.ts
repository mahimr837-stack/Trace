import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildEmailContextPrompt,
  EmailIntelError,
  isDisposableEmailDomain,
  parseDmarcFromTxtRecords,
  parseRawEmailHeaders,
  parseSpfFromTxtRecords,
  runBackendEmailIntel,
  validateEmailInput,
} from './emailIntel';
import { runEmailIntel, type EmailDnsResolver } from './emailIntelDns';

describe('validateEmailInput & isDisposableEmailDomain', () => {
  it('validates email addresses and detects known disposable domains', () => {
    assert.deepEqual(validateEmailInput('  Alice.Ops@Example.COM '), {
      valid: true,
      email: 'alice.ops@example.com',
      domain: 'example.com',
    });
    assert.equal(validateEmailInput('not-an-email').valid, false);
    assert.equal(validateEmailInput('user@localhost').valid, false);
    assert.equal(isDisposableEmailDomain('mailinator.com'), true);
    assert.equal(isDisposableEmailDomain('sub.tempmail.com'), true);
    assert.equal(isDisposableEmailDomain('example.com'), false);
  });
});

describe('SPF & DMARC TXT record parsing', () => {
  it('detects SPF hardfail/softfail and DMARC policy accurately', () => {
    const spfHard = parseSpfFromTxtRecords([
      'google-site-verification=abc',
      'v=spf1 include:_spf.google.com -all',
    ]);
    assert.equal(spfHard.present, true);
    assert.equal(spfHard.policy, 'hardfail');

    const spfSoft = parseSpfFromTxtRecords(['v=spf1 mx ~all']);
    assert.equal(spfSoft.present, true);
    assert.equal(spfSoft.policy, 'softfail');

    assert.equal(parseSpfFromTxtRecords(['unrelated txt']).present, false);

    const dmarc = parseDmarcFromTxtRecords([
      'v=DMARC1; p=reject; rua=mailto:dmarc@example.com',
    ]);
    assert.equal(dmarc.present, true);
    assert.equal(dmarc.policy, 'reject');

    assert.equal(parseDmarcFromTxtRecords([]).present, false);
  });
});

describe('parseRawEmailHeaders', () => {
  it('unfolds multi-line headers and returns Received hops in chronological order', () => {
    const raw = [
      'Return-Path: <bounce@spoofed.org>',
      'Received: from edge-mx.corp.net (edge-mx.corp.net [198.51.100.44])',
      '        by mail.recipient.com with ESMTPS id abc123;',
      '        Tue, 01 Dec 2026 14:10:00 +0000 (UTC)',
      'Received: from relay1.provider.net ([IPv6:2001:db8::42])',
      '        by edge-mx.corp.net with ESMTP;',
      '        Tue, 01 Dec 2026 14:09:30 +0000',
      'Received: from client-pc ([203.0.113.7])',
      '        by relay1.provider.net;',
      '        Tue, 01 Dec 2026 14:09:00 +0000',
      'X-Originating-IP: [203.0.113.7]',
      'From: "Target User" <target@example.com>',
      'To: analyst@trace.local',
      'Subject: Wire Transfer',
      '',
      'Body text should not be parsed as headers.',
    ].join('\r\n');

    const parsed = parseRawEmailHeaders(raw);
    assert.equal(parsed.from, '"Target User" <target@example.com>');
    assert.equal(parsed.to, 'analyst@trace.local');
    assert.equal(parsed.returnPath, '<bounce@spoofed.org>');
    assert.equal(parsed.xOriginatingIp, '203.0.113.7');
    assert.equal(parsed.hops.length, 3);

    // Chronological order: origin first (#1), final recipient MX last (#3)
    assert.equal(parsed.hops[0].hopNumber, 1);
    assert.equal(parsed.hops[0].ip, '203.0.113.7');
    assert.equal(parsed.hops[0].timestampIso, '2026-12-01T14:09:00.000Z');

    assert.equal(parsed.hops[1].hopNumber, 2);
    assert.equal(parsed.hops[1].ip, '2001:db8::42');

    assert.equal(parsed.hops[2].hopNumber, 3);
    assert.equal(parsed.hops[2].ip, '198.51.100.44');
    assert.equal(parsed.hops[2].timestampIso, '2026-12-01T14:10:00.000Z');
  });
});

describe('runEmailIntel (DNS + headers) & buildEmailContextPrompt', () => {
  it('resolves MX, SPF, DMARC via mocked DNS and embeds exact LLM prompt', async () => {
    const mockDns: EmailDnsResolver = {
      async resolveMx() {
        return [
          { exchange: 'mx2.example.com', priority: 20 },
          { exchange: 'mx1.example.com', priority: 10 },
        ];
      },
      async resolveTxt(host: string) {
        if (host === '_dmarc.example.com') {
          return [['v=DMARC1; p=quarantine; pct=100']];
        }
        return [['v=spf1 include:_spf.example.com -all']];
      },
    };

    const result = await runEmailIntel({
      email: 'ops@example.com',
      dnsImpl: mockDns,
    });

    assert.equal(result.mode, 'email');
    assert.equal(result.domainIntel?.domain, 'example.com');
    assert.equal(result.domainIntel?.isDisposable, false);
    assert.deepEqual(result.domainIntel?.mx, [
      { exchange: 'mx1.example.com', priority: 10 },
      { exchange: 'mx2.example.com', priority: 20 },
    ]);
    assert.equal(result.domainIntel?.spf.present, true);
    assert.equal(result.domainIntel?.spf.policy, 'hardfail');
    assert.equal(result.domainIntel?.dmarc.present, true);
    assert.equal(result.domainIntel?.dmarc.policy, 'quarantine');

    const prompt = buildEmailContextPrompt(result);
    assert.ok(
      prompt.startsWith(
        'Based on this email infrastructure and header routing, what can we infer? Is the domain configured securely (SPF/DMARC)? If headers are provided, look for anomalies indicating spoofing, a VPN/proxy relay, or origin server leaks.',
      ),
    );
    assert.match(prompt, /mx1\.example\.com/);
    assert.match(prompt, /p=quarantine/);
  });

  it('rejects missing input and unparseable headers with 400', async () => {
    await assert.rejects(
      () => runEmailIntel({}),
      (err: unknown) =>
        err instanceof EmailIntelError &&
        err.status === 400 &&
        err.code === 'MISSING_INPUT',
    );

    await assert.rejects(
      () => runEmailIntel({ headers: 'not valid headers at all' }),
      (err: unknown) =>
        err instanceof EmailIntelError &&
        err.status === 400 &&
        err.code === 'INVALID_HEADERS',
    );
  });

  it('POSTs to /api/osint/email-intel via runBackendEmailIntel', async () => {
    let sentUrl = '';
    let sentBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      sentUrl = String(input);
      sentBody = String(init?.body ?? '');
      return new Response(
        JSON.stringify({
          mode: 'email',
          email: 'user@example.com',
          domainIntel: {
            domain: 'example.com',
            isDisposable: false,
            mx: [],
            spf: { present: false, record: null, policy: 'unknown' },
            dmarc: { present: false, record: null, policy: null },
          },
          headersIntel: null,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const res = await runBackendEmailIntel({
      email: 'user@example.com',
      fetchImpl: mockFetch,
    });
    assert.equal(sentUrl, '/api/osint/email-intel');
    assert.deepEqual(JSON.parse(sentBody), { email: 'user@example.com' });
    assert.equal(res.domainIntel?.domain, 'example.com');
  });
});
