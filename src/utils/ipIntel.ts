import { isPrivateOrReservedIp } from './webRecon';

export interface IpIntelGeolocation {
  country: string | null;
  region: string | null;
  city: string | null;
  lat: number | null;
  lon: number | null;
  mapsUrl: string | null;
}

export interface IpIntelNetwork {
  isp: string | null;
  org: string | null;
  asn: string | null;
  mobile: boolean;
  proxy: boolean;
  hosting: boolean;
}

export interface IpIntelRegistration {
  networkName: string | null;
  cidr: string | null;
  registrationDate: string | null;
  abuseContact: string | null;
  handle?: string | null;
}

export interface IpIntelResult {
  ip: string;
  version: 4 | 6;
  geolocation: IpIntelGeolocation;
  network: IpIntelNetwork;
  registration: IpIntelRegistration;
  warnings: string[];
}

export class IpIntelError extends Error {
  status: number;
  code: string;
  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'IpIntelError';
    this.status = status;
    this.code = code;
  }
}

export const IP_API_FIELDS =
  'status,message,country,regionName,city,lat,lon,isp,org,as,mobile,proxy,hosting,query';

function isValidIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return false;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
  }
  return true;
}

function isValidIpv6(ip: string): boolean {
  if (!ip.includes(':')) return false;
  // Reject triple colons or multiple :: compressions
  if (ip.includes(':::')) return false;
  const doubleColonParts = ip.split('::');
  if (doubleColonParts.length > 2) return false;

  const parseGroups = (segment: string, allowTrailingIpv4: boolean): number | null => {
    if (!segment) return 0;
    const parts = segment.split(':');
    let count = 0;
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      if (allowTrailingIpv4 && i === parts.length - 1 && part.includes('.')) {
        if (!isValidIpv4(part)) return null;
        count += 2;
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null;
        count += 1;
      }
    }
    return count;
  };

  if (doubleColonParts.length === 1) {
    const groups = parseGroups(doubleColonParts[0], true);
    return groups === 8;
  }

  const left = parseGroups(doubleColonParts[0], false);
  const right = parseGroups(doubleColonParts[1], true);
  if (left === null || right === null) return false;
  return left + right < 8;
}

/**
 * Validates an IPv4 or IPv6 address and rejects loopback, private, link-local,
 * multicast, and reserved ranges.
 */
export function validatePublicIp(rawIp: string): {
  valid: boolean;
  normalized: string;
  version?: 4 | 6;
  code?: 'INVALID_IP' | 'PRIVATE_IP_BLOCKED';
  error?: string;
} {
  const cleaned = rawIp.trim().replace(/^\[|\]$/g, '');
  if (!cleaned) {
    return {
      valid: false,
      normalized: '',
      code: 'INVALID_IP',
      error: 'Enter an IPv4 or IPv6 address to analyze (e.g., 8.8.8.8).',
    };
  }

  let version: 4 | 6 | null = null;
  if (isValidIpv4(cleaned)) {
    version = 4;
  } else if (isValidIpv6(cleaned)) {
    version = 6;
  }

  if (!version) {
    return {
      valid: false,
      normalized: '',
      code: 'INVALID_IP',
      error: 'Invalid IP address. Expected a valid IPv4 or IPv6 address.',
    };
  }

  const normalized = cleaned.toLowerCase();
  if (isPrivateOrReservedIp(normalized)) {
    return {
      valid: false,
      normalized: '',
      code: 'PRIVATE_IP_BLOCKED',
      error:
        'Private, loopback, or reserved IP addresses cannot be queried (abuse/SSRF protection).',
    };
  }

  return { valid: true, normalized, version };
}

function cleanStr(value: unknown): string | null {
  return typeof value === 'string' && value.trim() ? value.trim() : null;
}

export function parseIpApiResponse(json: unknown): {
  geolocation: IpIntelGeolocation;
  network: IpIntelNetwork;
  warning?: string;
} {
  const emptyGeo: IpIntelGeolocation = {
    country: null,
    region: null,
    city: null,
    lat: null,
    lon: null,
    mapsUrl: null,
  };
  const emptyNet: IpIntelNetwork = {
    isp: null,
    org: null,
    asn: null,
    mobile: false,
    proxy: false,
    hosting: false,
  };

  if (!json || typeof json !== 'object') {
    return {
      geolocation: emptyGeo,
      network: emptyNet,
      warning: 'ip-api.com returned an unexpected payload.',
    };
  }

  const data = json as Record<string, unknown>;
  if (data.status === 'fail') {
    return {
      geolocation: emptyGeo,
      network: emptyNet,
      warning: `ip-api.com lookup failed: ${cleanStr(data.message) ?? 'unknown error'}.`,
    };
  }

  const lat =
    typeof data.lat === 'number' && Number.isFinite(data.lat) ? data.lat : null;
  const lon =
    typeof data.lon === 'number' && Number.isFinite(data.lon) ? data.lon : null;

  return {
    geolocation: {
      country: cleanStr(data.country),
      region: cleanStr(data.regionName),
      city: cleanStr(data.city),
      lat,
      lon,
      mapsUrl:
        lat !== null && lon !== null
          ? `https://www.google.com/maps?q=${lat},${lon}`
          : null,
    },
    network: {
      isp: cleanStr(data.isp),
      org: cleanStr(data.org),
      asn: cleanStr(data.as),
      mobile: data.mobile === true,
      proxy: data.proxy === true,
      hosting: data.hosting === true,
    },
  };
}

function extractVcardEmail(vcardArray: unknown): string | null {
  if (!Array.isArray(vcardArray) || vcardArray.length < 2) return null;
  const entries = vcardArray[1];
  if (!Array.isArray(entries)) return null;

  for (const row of entries) {
    if (!Array.isArray(row) || row.length < 4) continue;
    const fieldName = typeof row[0] === 'string' ? row[0].toLowerCase() : '';
    if (fieldName === 'email') {
      const value = cleanStr(row[3]);
      if (value && value.includes('@')) return value;
    }
  }
  return null;
}

function findRdapAbuseEmail(entities: unknown): string | null {
  if (!Array.isArray(entities)) return null;
  let fallbackEmail: string | null = null;

  const visit = (list: unknown[]): string | null => {
    for (const item of list) {
      if (!item || typeof item !== 'object') continue;
      const entity = item as {
        roles?: unknown;
        vcardArray?: unknown;
        entities?: unknown;
      };
      const roles = Array.isArray(entity.roles)
        ? entity.roles
            .filter((r): r is string => typeof r === 'string')
            .map((r) => r.toLowerCase())
        : [];
      const email = extractVcardEmail(entity.vcardArray);

      if (email && roles.includes('abuse')) {
        return email;
      }
      if (email && !fallbackEmail) {
        fallbackEmail = email;
      }
      if (Array.isArray(entity.entities)) {
        const nested = visit(entity.entities);
        if (nested) return nested;
      }
    }
    return null;
  };

  return visit(entities) ?? fallbackEmail;
}

export function parseRdapResponse(json: unknown): IpIntelRegistration {
  if (!json || typeof json !== 'object') {
    return {
      networkName: null,
      cidr: null,
      registrationDate: null,
      abuseContact: null,
      handle: null,
    };
  }

  const data = json as Record<string, unknown>;
  const networkName = cleanStr(data.name);
  const handle = cleanStr(data.handle);

  // Extract CIDR block(s) from cidr0_cidrs or fall back to startAddress - endAddress
  let cidr: string | null = null;
  if (Array.isArray(data.cidr0_cidrs) && data.cidr0_cidrs.length > 0) {
    const formatted = data.cidr0_cidrs
      .map((entry) => {
        if (!entry || typeof entry !== 'object') return null;
        const c = entry as {
          v4prefix?: unknown;
          v6prefix?: unknown;
          length?: unknown;
        };
        const prefix = cleanStr(c.v4prefix) ?? cleanStr(c.v6prefix);
        const len =
          typeof c.length === 'number' && Number.isFinite(c.length)
            ? c.length
            : null;
        return prefix && len !== null ? `${prefix}/${len}` : null;
      })
      .filter((v): v is string => Boolean(v));
    if (formatted.length > 0) {
      cidr = formatted.join(', ');
    }
  }
  if (!cidr) {
    const start = cleanStr(data.startAddress);
    const end = cleanStr(data.endAddress);
    if (start && end) {
      cidr = `${start} - ${end}`;
    }
  }

  // Registration date from RDAP events
  let registrationDate: string | null = null;
  if (Array.isArray(data.events)) {
    for (const ev of data.events) {
      if (!ev || typeof ev !== 'object') continue;
      const e = ev as { eventAction?: unknown; eventDate?: unknown };
      if (
        typeof e.eventAction === 'string' &&
        e.eventAction.toLowerCase() === 'registration'
      ) {
        registrationDate = cleanStr(e.eventDate);
        if (registrationDate) break;
      }
    }
  }

  const abuseContact = findRdapAbuseEmail(data.entities);

  return {
    networkName,
    cidr,
    registrationDate,
    abuseContact,
    handle,
  };
}

async function fetchJsonWithTimeout(
  url: string,
  timeoutMs: number,
  fetchImpl: typeof fetch,
  label: string,
): Promise<unknown> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      headers: {
        Accept: 'application/json, application/rdap+json',
        'User-Agent': 'TraceOSINT/1.0 (+https://github.com/mahimr837-stack/Trace)',
      },
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new Error(`${label} returned HTTP ${res.status}`);
    }
    return await res.json();
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new Error(
      isAbort
        ? `${label} timed out after ${Math.round(timeoutMs / 1000)}s.`
        : error instanceof Error
          ? error.message
          : `${label} failed.`,
    );
  } finally {
    clearTimeout(timer);
  }
}

export async function runIpIntel(params: {
  ip: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<IpIntelResult> {
  const { ip, fetchImpl = fetch, timeoutMs = 8_000 } = params;
  const validation = validatePublicIp(ip);
  if (!validation.valid || !validation.version) {
    throw new IpIntelError(
      validation.error || 'Invalid IP address.',
      400,
      validation.code ?? 'INVALID_IP',
    );
  }

  const encoded = encodeURIComponent(validation.normalized);
  const ipApiUrl = `http://ip-api.com/json/${encoded}?fields=${IP_API_FIELDS}`;
  const rdapUrl = `https://rdap.org/ip/${encoded}`;

  const [geoSettled, rdapSettled] = await Promise.allSettled([
    fetchJsonWithTimeout(ipApiUrl, timeoutMs, fetchImpl, 'ip-api.com'),
    fetchJsonWithTimeout(rdapUrl, timeoutMs, fetchImpl, 'rdap.org'),
  ]);

  const warnings: string[] = [];
  let geolocation: IpIntelGeolocation = {
    country: null,
    region: null,
    city: null,
    lat: null,
    lon: null,
    mapsUrl: null,
  };
  let network: IpIntelNetwork = {
    isp: null,
    org: null,
    asn: null,
    mobile: false,
    proxy: false,
    hosting: false,
  };
  let registration: IpIntelRegistration = {
    networkName: null,
    cidr: null,
    registrationDate: null,
    abuseContact: null,
    handle: null,
  };

  if (geoSettled.status === 'fulfilled') {
    const parsed = parseIpApiResponse(geoSettled.value);
    geolocation = parsed.geolocation;
    network = parsed.network;
    if (parsed.warning) warnings.push(parsed.warning);
  } else {
    warnings.push(
      geoSettled.reason instanceof Error
        ? geoSettled.reason.message
        : 'Geolocation lookup failed.',
    );
  }

  if (rdapSettled.status === 'fulfilled') {
    registration = parseRdapResponse(rdapSettled.value);
  } else {
    warnings.push(
      rdapSettled.reason instanceof Error
        ? rdapSettled.reason.message
        : 'RDAP registration lookup failed.',
    );
  }

  if (geoSettled.status === 'rejected' && rdapSettled.status === 'rejected') {
    const isTimeout = warnings.every((w) => /timed out/i.test(w));
    throw new IpIntelError(
      `IP intelligence lookups failed: ${warnings.join(' | ')}`,
      isTimeout ? 504 : 502,
      isTimeout ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_FAILED',
    );
  }

  return {
    ip: validation.normalized,
    version: validation.version,
    geolocation,
    network,
    registration,
    warnings,
  };
}

/**
 * Builds the LLM infrastructure context prompt for an IP intelligence result.
 */
export function buildIpContextPrompt(intel: IpIntelResult): string {
  const activeFlags = [
    intel.network.hosting ? 'Hosting' : null,
    intel.network.proxy ? 'Proxy' : null,
    intel.network.mobile ? 'Mobile' : null,
  ].filter(Boolean);

  const lines: string[] = [
    "Based on this IP's geolocation, ISP, ASN, and hosting/proxy flags, infer the likely nature of this IP. Is it a residential connection, a corporate VPN, a cloud hosting provider, or a known malicious proxy? Note any mismatches between the geolocation and the registered network block.",
    '',
    `Target IP: ${intel.ip} (IPv${intel.version})`,
    '',
    'Geolocation:',
    `- Country: ${intel.geolocation.country ?? '(unknown)'}`,
    `- Region: ${intel.geolocation.region ?? '(unknown)'}`,
    `- City: ${intel.geolocation.city ?? '(unknown)'}`,
    `- Coordinates: ${
      intel.geolocation.lat !== null && intel.geolocation.lon !== null
        ? `${intel.geolocation.lat}, ${intel.geolocation.lon}`
        : '(unknown)'
    }`,
    '',
    'Network / ASN:',
    `- ISP: ${intel.network.isp ?? '(unknown)'}`,
    `- Organization: ${intel.network.org ?? '(unknown)'}`,
    `- ASN: ${intel.network.asn ?? '(unknown)'}`,
    `- Flags: ${activeFlags.length > 0 ? activeFlags.join(', ') : 'None (no hosting/proxy/mobile flags)'}`,
    '',
    'RDAP Registration:',
    `- Network Name: ${intel.registration.networkName ?? '(unknown)'}`,
    `- CIDR Block: ${intel.registration.cidr ?? '(unknown)'}`,
    `- Registration Date: ${intel.registration.registrationDate ?? '(unknown)'}`,
    `- Abuse Contact: ${intel.registration.abuseContact ?? '(unknown)'}`,
    '',
    'Keep the assessment concise, structured, and strictly grounded in the observed geolocation, ASN, and RDAP records.',
  ];

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/ip-intel`.
 */
export async function runBackendIpIntel(params: {
  ip: string;
  fetchImpl?: typeof fetch;
}): Promise<IpIntelResult> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20_000);

  let res: Response;
  try {
    res = await fetchFn('/api/osint/ip-intel', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip: params.ip.trim() }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new Error(
      isAbort
        ? 'IP intelligence request timed out after 20s.'
        : error instanceof Error
          ? `Network error running IP intel: ${error.message}`
          : 'Network error running IP intel.',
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
        : `IP intelligence lookup failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  return json as IpIntelResult;
}
