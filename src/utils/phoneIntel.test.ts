import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildPhoneContextPrompt,
  buildPhoneMessengerLinks,
  formatLineTypeLabel,
  runBackendPhoneIntel,
} from './phoneIntel';
import {
  parseAndAnalyzePhoneNumber,
  PhoneIntelError,
} from './phoneIntelParser';

describe('parseAndAnalyzePhoneNumber', () => {
  it('parses a valid US number with defaultCountry US and resolves region and links', () => {
    const res = parseAndAnalyzePhoneNumber({
      phone: '(415) 555-2671',
      defaultCountry: 'US',
    });

    assert.equal(res.valid, true);
    assert.equal(res.e164, '+14155552671');
    assert.equal(res.international, '+1 415 555 2671');
    assert.equal(res.national, '(415) 555-2671');
    assert.equal(res.countryCode, 'US');
    assert.equal(res.country, 'United States');
    assert.equal(res.callingCode, '1');
    assert.equal(res.region, 'San Francisco, California');
    assert.equal(res.lineType, 'Landline / Mobile');
    assert.deepEqual(res.links, {
      whatsapp: 'https://wa.me/14155552671',
      telegram: 'https://t.me/+14155552671',
      signal: 'https://signal.me/#p/+14155552671',
    });
  });

  it('parses valid UK landline, mobile, and VoIP numbers accurately', () => {
    const ukLandline = parseAndAnalyzePhoneNumber({
      phone: '020 7946 0958',
      defaultCountry: 'GB',
    });
    assert.equal(ukLandline.e164, '+442079460958');
    assert.equal(ukLandline.countryCode, 'GB');
    assert.equal(ukLandline.country, 'United Kingdom');
    assert.equal(ukLandline.region, 'London');
    assert.equal(ukLandline.lineType, 'Landline');

    const ukMobile = parseAndAnalyzePhoneNumber({
      phone: '+44 7400 123456',
    });
    assert.equal(ukMobile.e164, '+447400123456');
    assert.equal(ukMobile.countryCode, 'GB');
    assert.equal(ukMobile.lineType, 'Mobile');

    const ukVoip = parseAndAnalyzePhoneNumber({
      phone: '+44 56 0123 4567',
    });
    assert.equal(ukVoip.countryCode, 'GB');
    assert.equal(ukVoip.lineType, 'VoIP');
  });

  it('rejects invalid phone numbers and unsupported country codes with 400 PhoneIntelError', () => {
    for (const bad of ['', '12345', 'not-a-phone', '+1 000 000 0000']) {
      assert.throws(
        () => parseAndAnalyzePhoneNumber({ phone: bad, defaultCountry: 'US' }),
        (err: unknown) =>
          err instanceof PhoneIntelError &&
          err.status === 400 &&
          err.code === 'INVALID_PHONE',
      );
    }

    assert.throws(
      () =>
        parseAndAnalyzePhoneNumber({
          phone: '4155552671',
          defaultCountry: 'ZZ',
        }),
      (err: unknown) =>
        err instanceof PhoneIntelError &&
        err.status === 400 &&
        err.code === 'INVALID_COUNTRY',
    );
  });
});

describe('formatLineTypeLabel, buildPhoneMessengerLinks & LLM prompt', () => {
  it('formats line types and builds WhatsApp, Telegram, and Signal links', () => {
    assert.equal(formatLineTypeLabel('MOBILE'), 'Mobile');
    assert.equal(formatLineTypeLabel('FIXED_LINE'), 'Landline');
    assert.equal(formatLineTypeLabel('VOIP'), 'VoIP');
    assert.equal(formatLineTypeLabel(null), 'Unknown');

    assert.deepEqual(buildPhoneMessengerLinks('+442079460958'), {
      whatsapp: 'https://wa.me/442079460958',
      telegram: 'https://t.me/+442079460958',
      signal: 'https://signal.me/#p/+442079460958',
    });
  });

  it('embeds exact requested telecom context prompt', () => {
    const parsed = parseAndAnalyzePhoneNumber({
      phone: '+44 56 0123 4567',
    });
    const prompt = buildPhoneContextPrompt(parsed);

    assert.ok(
      prompt.includes(
        "Based on this phone number's country, region, and line type (mobile/landline/VoIP), what can we infer about the target's likely geographic presence or operational security? A VoIP number from a specific region might indicate evasion, whereas a landline indicates a fixed physical location.",
      ),
    );
    assert.ok(prompt.includes('+445601234567'));
    assert.ok(prompt.includes('VoIP'));
  });
});

describe('runBackendPhoneIntel', () => {
  it('POSTs { phone, defaultCountry } to /api/osint/phone-intel', async () => {
    let capturedUrl = '';
    let capturedBody = '';
    const sample = parseAndAnalyzePhoneNumber({
      phone: '+14155552671',
      defaultCountry: 'US',
    });

    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      capturedBody = String(init?.body ?? '');
      return new Response(JSON.stringify(sample), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const res = await runBackendPhoneIntel({
      phone: '+1 415 555 2671',
      defaultCountry: 'us',
      fetchImpl: mockFetch,
    });
    assert.equal(capturedUrl, '/api/osint/phone-intel');
    assert.deepEqual(JSON.parse(capturedBody), {
      phone: '+1 415 555 2671',
      defaultCountry: 'US',
    });
    assert.equal(res.e164, '+14155552671');
  });
});
