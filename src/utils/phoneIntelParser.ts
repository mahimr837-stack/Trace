import {
  isSupportedCountry,
  parsePhoneNumberFromString,
  type CountryCode,
} from 'libphonenumber-js/max';
import {
  buildPhoneMessengerLinks,
  formatLineTypeLabel,
  type PhoneIntelResult,
} from './phoneIntel';

export class PhoneIntelError extends Error {
  status: number;
  code: string;
  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'PhoneIntelError';
    this.status = status;
    this.code = code;
  }
}

const regionDisplayNames =
  typeof Intl !== 'undefined' && typeof Intl.DisplayNames === 'function'
    ? new Intl.DisplayNames(['en'], { type: 'region' })
    : null;

const US_AREA_CODE_REGIONS: Record<string, string> = {
  '201': 'Northern New Jersey',
  '202': 'Washington, D.C.',
  '206': 'Seattle, Washington',
  '212': 'New York City, New York',
  '213': 'Los Angeles, California',
  '214': 'Dallas, Texas',
  '215': 'Philadelphia, Pennsylvania',
  '305': 'Miami, Florida',
  '310': 'Los Angeles, California',
  '312': 'Chicago, Illinois',
  '404': 'Atlanta, Georgia',
  '408': 'San Jose, California',
  '415': 'San Francisco, California',
  '512': 'Austin, Texas',
  '617': 'Boston, Massachusetts',
  '646': 'New York City, New York',
  '650': 'San Mateo / Silicon Valley, California',
  '702': 'Las Vegas, Nevada',
  '713': 'Houston, Texas',
  '718': 'New York City, New York',
  '800': 'Toll-Free (North America)',
  '833': 'Toll-Free (North America)',
  '844': 'Toll-Free (North America)',
  '855': 'Toll-Free (North America)',
  '866': 'Toll-Free (North America)',
  '877': 'Toll-Free (North America)',
  '888': 'Toll-Free (North America)',
  '917': 'New York City, New York',
};

const GB_AREA_PREFIX_REGIONS: Array<[string, string]> = [
  ['20', 'London'],
  ['121', 'Birmingham'],
  ['131', 'Edinburgh'],
  ['141', 'Glasgow'],
  ['151', 'Liverpool'],
  ['161', 'Manchester'],
  ['113', 'Leeds'],
  ['117', 'Bristol'],
  ['118', 'Reading'],
  ['28', 'Northern Ireland'],
  ['29', 'Cardiff'],
];

function resolveCountryName(countryCode: string | null): string | null {
  if (!countryCode) return null;
  try {
    return regionDisplayNames?.of(countryCode) ?? countryCode;
  } catch {
    return countryCode;
  }
}

function inferNumberingRegion(
  countryCode: string | null,
  nationalNumber: string,
): string | null {
  if (!countryCode || !nationalNumber) return null;

  if (countryCode === 'US' && nationalNumber.length === 10) {
    const npa = nationalNumber.slice(0, 3);
    return US_AREA_CODE_REGIONS[npa] ?? null;
  }

  if (countryCode === 'GB') {
    for (const [prefix, label] of GB_AREA_PREFIX_REGIONS) {
      if (nationalNumber.startsWith(prefix)) {
        return label;
      }
    }
  }

  return null;
}

export function normalizeDefaultCountry(
  rawCountry?: string,
): CountryCode | undefined {
  if (!rawCountry) return 'US';
  const upper = rawCountry.trim().toUpperCase();
  if (!upper) return 'US';
  if (!/^[A-Z]{2}$/.test(upper) || !isSupportedCountry(upper)) {
    throw new PhoneIntelError(
      `Unsupported 2-letter country code: "${rawCountry}".`,
      400,
      'INVALID_COUNTRY',
    );
  }
  return upper as CountryCode;
}

/**
 * Parses and validates a phone number using `libphonenumber-js/max`.
 * Throws `PhoneIntelError(400)` if the input is empty or invalid.
 */
export function parseAndAnalyzePhoneNumber(params: {
  phone: string;
  defaultCountry?: string;
}): PhoneIntelResult {
  const rawPhone = params.phone.trim();
  if (!rawPhone) {
    throw new PhoneIntelError(
      'Enter a phone number to analyze (e.g., +1 415 555 2671).',
      400,
      'INVALID_PHONE',
    );
  }

  const defaultCountry = normalizeDefaultCountry(params.defaultCountry);
  const parsed = parsePhoneNumberFromString(rawPhone, defaultCountry);

  if (!parsed || !parsed.isValid()) {
    throw new PhoneIntelError(
      'Invalid phone number format for the selected country.',
      400,
      'INVALID_PHONE',
    );
  }

  const e164 = parsed.format('E.164');
  const countryCode = parsed.country ?? null;
  const lineTypeCode = parsed.getType() ?? null;

  return {
    input: rawPhone,
    valid: true,
    e164,
    international: parsed.formatInternational(),
    national: parsed.formatNational(),
    countryCode,
    country: resolveCountryName(countryCode),
    callingCode: String(parsed.countryCallingCode),
    region: inferNumberingRegion(countryCode, parsed.nationalNumber),
    lineType: formatLineTypeLabel(lineTypeCode),
    lineTypeCode,
    links: buildPhoneMessengerLinks(e164),
  };
}
