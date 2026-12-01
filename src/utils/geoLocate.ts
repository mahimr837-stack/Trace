export const NOMINATIM_REVERSE_URL =
  'https://nominatim.openstreetmap.org/reverse';
export const NOMINATIM_USER_AGENT = 'Traceboard-OSINT/1.0';

export interface GeoLocateAddress {
  house_number: string | null;
  road: string | null;
  city: string | null;
  state: string | null;
  postcode: string | null;
  country: string | null;
}

export interface GeoLocateResult {
  lat: number;
  lon: number;
  display_name: string;
  address: GeoLocateAddress;
}

export interface GeoMapLinks {
  googleMaps: string;
  openStreetMap: string;
  googleEarth: string;
}

export class GeoLocateError extends Error {
  status: number;
  code: string;
  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'GeoLocateError';
    this.status = status;
    this.code = code;
  }
}

const NUMERIC_COORD_PATTERN = /^[+-]?(?:\d+\.?\d*|\.\d+)$/;

function parseCoordinateValue(raw: unknown): number | null {
  if (typeof raw === 'number') {
    return Number.isFinite(raw) ? raw : null;
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed || !NUMERIC_COORD_PATTERN.test(trimmed)) {
      return null;
    }
    const parsed = Number(trimmed);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

export function validateCoordinates(
  rawLat: unknown,
  rawLon: unknown,
):
  | { valid: true; lat: number; lon: number }
  | { valid: false; error: string } {
  const lat = parseCoordinateValue(rawLat);
  const lon = parseCoordinateValue(rawLon);

  if (lat === null || lon === null) {
    return {
      valid: false,
      error:
        'Latitude and longitude must be valid decimal numbers (e.g., 48.8584, 2.2945).',
    };
  }

  if (lat < -90 || lat > 90) {
    return {
      valid: false,
      error: 'Latitude must be between -90 and 90 degrees.',
    };
  }

  if (lon < -180 || lon > 180) {
    return {
      valid: false,
      error: 'Longitude must be between -180 and 180 degrees.',
    };
  }

  return { valid: true, lat, lon };
}

export function buildNominatimReverseUrl(lat: number, lon: number): string {
  return `${NOMINATIM_REVERSE_URL}?format=json&lat=${encodeURIComponent(
    String(lat),
  )}&lon=${encodeURIComponent(String(lon))}&zoom=18&addressdetails=1`;
}

function cleanStr(value: unknown): string | null {
  return typeof value === 'string' && value.trim() ? value.trim() : null;
}

export function parseNominatimResponse(
  json: unknown,
  lat: number,
  lon: number,
): GeoLocateResult {
  if (!json || typeof json !== 'object') {
    throw new GeoLocateError(
      'Invalid response received from OpenStreetMap Nominatim.',
      502,
      'UPSTREAM_INVALID_JSON',
    );
  }

  const record = json as Record<string, unknown>;
  if (typeof record.error === 'string' && record.error.trim()) {
    throw new GeoLocateError(
      record.error.trim() === 'Unable to geocode'
        ? 'Unable to geocode these coordinates (no mapped address at this location).'
        : record.error.trim(),
      404,
      'UNABLE_TO_GEOCODE',
    );
  }

  const addr =
    record.address && typeof record.address === 'object'
      ? (record.address as Record<string, unknown>)
      : {};

  const address: GeoLocateAddress = {
    house_number: cleanStr(addr.house_number),
    road:
      cleanStr(addr.road) ??
      cleanStr(addr.pedestrian) ??
      cleanStr(addr.footway) ??
      cleanStr(addr.path) ??
      cleanStr(addr.street),
    city:
      cleanStr(addr.city) ??
      cleanStr(addr.town) ??
      cleanStr(addr.village) ??
      cleanStr(addr.hamlet) ??
      cleanStr(addr.municipality) ??
      cleanStr(addr.suburb),
    state:
      cleanStr(addr.state) ??
      cleanStr(addr.region) ??
      cleanStr(addr.province) ??
      cleanStr(addr.county),
    postcode: cleanStr(addr.postcode),
    country: cleanStr(addr.country),
  };

  const displayName =
    cleanStr(record.display_name) ??
    [address.road, address.city, address.state, address.country]
      .filter(Boolean)
      .join(', ');

  if (
    !displayName &&
    !address.road &&
    !address.city &&
    !address.state &&
    !address.country
  ) {
    throw new GeoLocateError(
      'No address details found for the provided coordinates.',
      404,
      'UNABLE_TO_GEOCODE',
    );
  }

  return {
    lat,
    lon,
    display_name: displayName,
    address,
  };
}

export async function runReverseGeocode(params: {
  lat: unknown;
  lon: unknown;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<GeoLocateResult> {
  const { lat, lon, timeoutMs = 10_000, fetchImpl = fetch } = params;

  const validated = validateCoordinates(lat, lon);
  if (!validated.valid) {
    throw new GeoLocateError(validated.error, 400, 'INVALID_COORDINATES');
  }

  const url = buildNominatimReverseUrl(validated.lat, validated.lon);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let res: Response;
  try {
    res = await fetchImpl(url, {
      method: 'GET',
      headers: {
        'User-Agent': NOMINATIM_USER_AGENT,
        Accept: 'application/json',
      },
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new GeoLocateError(
      isAbort
        ? `OpenStreetMap Nominatim timed out after ${Math.round(timeoutMs / 1000)}s.`
        : 'Network error contacting OpenStreetMap Nominatim.',
      504,
      isAbort ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_NETWORK_ERROR',
    );
  } finally {
    clearTimeout(timer);
  }

  if (res.status === 429) {
    throw new GeoLocateError(
      'OpenStreetMap Nominatim rate limit reached. Wait a moment and retry.',
      429,
      'NOMINATIM_RATE_LIMITED',
    );
  }

  const rawText = await res.text().catch(() => '');
  let json: unknown = null;
  if (rawText.trim()) {
    try {
      json = JSON.parse(rawText);
    } catch {
      json = null;
    }
  }

  if (!res.ok) {
    throw new GeoLocateError(
      `OpenStreetMap Nominatim returned HTTP ${res.status}.`,
      502,
      'UPSTREAM_ERROR',
    );
  }

  return parseNominatimResponse(json, validated.lat, validated.lon);
}

export function buildMapLinks(lat: number, lon: number): GeoMapLinks {
  return {
    googleMaps: `https://www.google.com/maps?q=${lat},${lon}`,
    openStreetMap: `https://www.openstreetmap.org/?mlat=${lat}&mlon=${lon}#map=18/${lat}/${lon}`,
    googleEarth: `https://earth.google.com/web/@${lat},${lon},500a,1000d,35y,0h,0t,0r`,
  };
}

/**
 * Builds the LLM terrain and location-context analysis prompt from reverse-geocoded data.
 */
export function buildGeoTerrainPrompt(result: GeoLocateResult): string {
  const { address } = result;
  const streetLine = [address.house_number, address.road]
    .filter(Boolean)
    .join(' ');

  const lines: string[] = [
    "Based on this exact physical address (Road, City, State, Country), what can we infer about the target's surroundings? Is this likely a residential area, a commercial district, a rural location, or an industrial zone? Note any strategic or geographic significance.",
    '',
    `Coordinates: ${result.lat}, ${result.lon}`,
    `Display Name: ${result.display_name || 'N/A'}`,
    `House Number: ${address.house_number ?? 'N/A'}`,
    `Road: ${streetLine || 'N/A'}`,
    `City: ${address.city ?? 'N/A'}`,
    `State: ${address.state ?? 'N/A'}`,
    `Postcode: ${address.postcode ?? 'N/A'}`,
    `Country: ${address.country ?? 'N/A'}`,
    '',
    'Provide a concise, structured geospatial assessment grounded in the observed address and coordinates.',
  ];

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/geo-intel`.
 */
export async function runBackendGeoIntel(params: {
  lat: number;
  lon: number;
  fetchImpl?: typeof fetch;
}): Promise<GeoLocateResult> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20_000);

  let res: Response;
  try {
    res = await fetchFn('/api/osint/geo-intel', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        lat: params.lat,
        lon: params.lon,
      }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new Error(
      isAbort
        ? 'Reverse geocoding request timed out after 20s.'
        : error instanceof Error
          ? `Network error running reverse geocode: ${error.message}`
          : 'Network error running reverse geocode.',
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
        : `Reverse geocoding failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  return json as GeoLocateResult;
}
