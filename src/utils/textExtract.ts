export const MAX_TEXT_EXTRACT_BYTES = 50 * 1024; // 50 KB

export interface ExtractedEntities {
  emails: string[];
  ips: string[];
  domains: string[];
  urls: string[];
  cryptos: string[];
  phones: string[];
}

export type TextEntityCategory = keyof ExtractedEntities;

export type TextEntitySelectionMap = Partial<Record<TextEntityCategory, string>>;

export class TextExtractError extends Error {
  status: number;
  code: string;
  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'TextExtractError';
    this.status = status;
    this.code = code;
  }
}

export function createEmptyExtractedEntities(): ExtractedEntities {
  return {
    emails: [],
    ips: [],
    domains: [],
    urls: [],
    cryptos: [],
    phones: [],
  };
}

export function countExtractedEntities(
  extracted: ExtractedEntities | null | undefined,
): number {
  if (!extracted) return 0;
  return (
    extracted.emails.length +
    extracted.ips.length +
    extracted.domains.length +
    extracted.urls.length +
    extracted.cryptos.length +
    extracted.phones.length
  );
}

export function inferCryptoNetwork(address: string): 'bitcoin' | 'ethereum' {
  return /^0x[a-fA-F0-9]{40}$/.test(address.trim()) ? 'ethereum' : 'bitcoin';
}

function hostnameFromUrl(rawUrl: string | undefined): string | null {
  if (!rawUrl) return null;
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase();
    return host || null;
  } catch {
    return null;
  }
}

export type TextPipeTargetKind =
  | 'identity'
  | 'domain'
  | 'ipIntel'
  | 'crypto'
  | 'phone';

export interface ResolvedTextPipePayload {
  kind: TextPipeTargetKind;
  value: string;
  cryptoNetwork?: 'bitcoin' | 'ethereum';
  identityType?: 'email' | 'username';
}

/**
 * Resolves the best extracted entity from a TextNode for a given downstream node kind,
 * preferring any entity explicitly selected by the user via clickable pill/badge.
 */
export function resolveEntityForTargetKind(params: {
  extracted: ExtractedEntities | null | undefined;
  selectedByCategory?: TextEntitySelectionMap | null;
  targetKind: TextPipeTargetKind;
}): ResolvedTextPipePayload | null {
  const { extracted, selectedByCategory, targetKind } = params;
  if (!extracted) return null;

  switch (targetKind) {
    case 'identity': {
      const value =
        selectedByCategory?.emails &&
        extracted.emails.includes(selectedByCategory.emails)
          ? selectedByCategory.emails
          : extracted.emails[0];
      if (!value) return null;
      return { kind: 'identity', value, identityType: 'email' };
    }
    case 'domain': {
      const selectedDomain =
        selectedByCategory?.domains &&
        extracted.domains.includes(selectedByCategory.domains)
          ? selectedByCategory.domains
          : null;
      const selectedUrlHost =
        selectedByCategory?.urls &&
        extracted.urls.includes(selectedByCategory.urls)
          ? hostnameFromUrl(selectedByCategory.urls)
          : null;
      const value =
        selectedDomain ??
        extracted.domains[0] ??
        selectedUrlHost ??
        hostnameFromUrl(extracted.urls[0]);
      if (!value) return null;
      return { kind: 'domain', value };
    }
    case 'ipIntel': {
      const value =
        selectedByCategory?.ips &&
        extracted.ips.includes(selectedByCategory.ips)
          ? selectedByCategory.ips
          : extracted.ips[0];
      if (!value) return null;
      return { kind: 'ipIntel', value };
    }
    case 'crypto': {
      const value =
        selectedByCategory?.cryptos &&
        extracted.cryptos.includes(selectedByCategory.cryptos)
          ? selectedByCategory.cryptos
          : extracted.cryptos[0];
      if (!value) return null;
      return {
        kind: 'crypto',
        value,
        cryptoNetwork: inferCryptoNetwork(value),
      };
    }
    case 'phone': {
      const value =
        selectedByCategory?.phones &&
        extracted.phones.includes(selectedByCategory.phones)
          ? selectedByCategory.phones
          : extracted.phones[0];
      if (!value) return null;
      return { kind: 'phone', value };
    }
  }
}

export function getUtf8ByteLength(text: string): number {
  if (typeof TextEncoder !== 'undefined') {
    return new TextEncoder().encode(text).length;
  }
  return text.length;
}

/**
 * Frontend client helper calling `POST /api/osint/text-extract`.
 */
export async function runBackendTextExtract(params: {
  text: string;
  fetchImpl?: typeof fetch;
}): Promise<ExtractedEntities> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);

  let res: Response;
  try {
    res = await fetchFn('/api/osint/text-extract', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: params.text }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new Error(
      isAbort
        ? 'Entity extraction request timed out after 15s.'
        : error instanceof Error
          ? `Network error extracting entities: ${error.message}`
          : 'Network error extracting entities.',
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
        : `Entity extraction failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  const obj = (json && typeof json === 'object' ? json : {}) as Partial<ExtractedEntities>;
  return {
    emails: Array.isArray(obj.emails) ? obj.emails : [],
    ips: Array.isArray(obj.ips) ? obj.ips : [],
    domains: Array.isArray(obj.domains) ? obj.domains : [],
    urls: Array.isArray(obj.urls) ? obj.urls : [],
    cryptos: Array.isArray(obj.cryptos) ? obj.cryptos : [],
    phones: Array.isArray(obj.phones) ? obj.phones : [],
  };
}
