export interface PhoneMessengerLinks {
  whatsapp: string;
  telegram: string;
  signal: string;
}

export interface PhoneIntelResult {
  input: string;
  valid: boolean;
  e164: string;
  international: string;
  national: string;
  countryCode: string | null;
  country: string | null;
  callingCode: string;
  region: string | null;
  lineType: string;
  lineTypeCode: string | null;
  links: PhoneMessengerLinks;
}

export const LINE_TYPE_LABELS: Record<string, string> = {
  MOBILE: 'Mobile',
  FIXED_LINE: 'Landline',
  FIXED_LINE_OR_MOBILE: 'Landline / Mobile',
  VOIP: 'VoIP',
  TOLL_FREE: 'Toll-Free',
  PREMIUM_RATE: 'Premium Rate',
  SHARED_COST: 'Shared Cost',
  PERSONAL_NUMBER: 'Personal Number',
  PAGER: 'Pager',
  UAN: 'UAN',
  VOICEMAIL: 'Voicemail',
};

export function formatLineTypeLabel(rawType: string | undefined | null): string {
  if (!rawType) return 'Unknown';
  const upper = rawType.toUpperCase();
  return LINE_TYPE_LABELS[upper] ?? rawType;
}

export function buildPhoneMessengerLinks(e164: string): PhoneMessengerLinks {
  const digits = e164.replace(/[^\d]/g, '');
  return {
    whatsapp: `https://wa.me/${digits}`,
    telegram: `https://t.me/+${digits}`,
    signal: `https://signal.me/#p/+${digits}`,
  };
}

/**
 * Builds the LLM telecom context synthesis prompt from parsed phone telemetry.
 */
export function buildPhoneContextPrompt(intel: PhoneIntelResult): string {
  const lines: string[] = [
    "Based on this phone number's country, region, and line type (mobile/landline/VoIP), what can we infer about the target's likely geographic presence or operational security? A VoIP number from a specific region might indicate evasion, whereas a landline indicates a fixed physical location.",
    '',
    `Number (E.164): ${intel.e164}`,
    `International Format: ${intel.international}`,
    `National Format: ${intel.national}`,
    `Country: ${intel.country ?? '(unknown)'}${intel.countryCode ? ` (${intel.countryCode}, +${intel.callingCode})` : ''}`,
    `Region / Area: ${intel.region ?? '(unavailable from numbering plan)'}`,
    `Line Type: ${intel.lineType}${intel.lineTypeCode ? ` (${intel.lineTypeCode})` : ''}`,
    '',
    'Keep the assessment concise, structured, and strictly grounded in the telecom numbering metadata without overstating attribution.',
  ];

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/phone-intel`.
 */
export async function runBackendPhoneIntel(params: {
  phone: string;
  defaultCountry?: string;
  fetchImpl?: typeof fetch;
}): Promise<PhoneIntelResult> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);

  let res: Response;
  try {
    res = await fetchFn('/api/osint/phone-intel', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        phone: params.phone.trim(),
        defaultCountry: params.defaultCountry?.trim().toUpperCase() || undefined,
      }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new Error(
      isAbort
        ? 'Phone intelligence request timed out after 15s.'
        : error instanceof Error
          ? `Network error running phone intel: ${error.message}`
          : 'Network error running phone intel.',
    );
  } finally {
    clearTimeout(timer);
  }

  const rawText = await res.text().catch(() => '');
  let json: unknown = null;
  if (rawText) {
    try {
      json = JSON.parse(rawText);
    } catch {
      json = null;
    }
  }

  if (!res.ok) {
    const errMsg =
      json &&
      typeof json === 'object' &&
      typeof (json as { error?: unknown }).error === 'string'
        ? (json as { error: string }).error
        : `Phone analysis failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  return json as PhoneIntelResult;
}
