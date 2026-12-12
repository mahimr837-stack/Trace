import { parseGeoIntelStructuredResponse } from './geoIntel';

/**
 * Overpass bounding box tuple: `[south, west, north, east]` (`[minLat, minLon, maxLat, maxLon]`).
 */
export type OverpassBoundingBox = [number, number, number, number];

export const DEFAULT_DHAKA_BBOX: OverpassBoundingBox = [23.7, 90.3, 23.9, 90.5];
export const MAX_OVERPASS_BBOX_SPAN_DEG = 2.5;
export const DEFAULT_OVERPASS_RADIUS_METERS = 250;
export const MAX_OVERPASS_RESULTS = 40;

export const OVERPASS_API_ENDPOINTS = [
  'https://maps.mail.ru/osm/tools/overpass/api/interpreter',
  'https://overpass-api.de/api/interpreter',
  'https://overpass.private.coffee/api/interpreter',
  'https://overpass.kumi.systems/api/interpreter',
] as const;

export const OVERPASS_USER_AGENT =
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

export const COUNTRY_HINT_PRESET_BBOXES: Record<string, OverpassBoundingBox> = {
  bangladesh: [23.7, 90.3, 23.9, 90.5], // Dhaka metro
  dhaka: [23.7, 90.3, 23.9, 90.5],
  chittagong: [22.28, 91.75, 22.42, 91.88],
  chattogram: [22.28, 91.75, 22.42, 91.88],
  sylhet: [24.85, 91.82, 24.95, 91.93],
  india: [28.52, 77.08, 28.72, 77.32],
  kolkata: [22.48, 88.28, 22.65, 88.45],
  pakistan: [24.82, 66.98, 24.98, 67.18],
  nepal: [27.65, 85.26, 27.76, 85.38],
  myanmar: [16.75, 96.08, 16.92, 96.24],
};

export interface OverpassCandidatePin {
  lat: number;
  lon: number;
  tags: Record<string, string>;
}

export class OverpassGeoError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(message: string, status = 500, code = 'OVERPASS_QUERY_FAILED') {
    super(message);
    this.name = 'OverpassGeoError';
    this.status = status;
    this.code = code;
  }
}

export function formatBoundingBoxText(bbox: OverpassBoundingBox): string {
  return `[${bbox.map((n) => Number(n.toFixed(4))).join(', ')}]`;
}

export function resolveCountryPresetBbox(
  countryHint: string | null | undefined,
): OverpassBoundingBox | null {
  if (!countryHint || typeof countryHint !== 'string') return null;
  const key = countryHint.trim().toLowerCase();
  return COUNTRY_HINT_PRESET_BBOXES[key] ?? null;
}

/**
 * Builds the exact Google Street View URL for a `(lat, lon)` pin.
 */
export function buildGoogleStreetViewUrl(lat: number, lon: number): string {
  return `https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=${lat},${lon}`;
}

/**
 * Parses and validates an Overpass bounding box `[south, west, north, east]` from an array or string.
 */
export function parseBoundingBoxInput(
  raw: unknown,
):
  | { valid: true; bbox: OverpassBoundingBox }
  | { valid: false; error: string } {
  let nums: number[] = [];

  if (Array.isArray(raw)) {
    nums = raw.map((v) => Number(v));
  } else if (typeof raw === 'string') {
    const trimmed = raw.trim().replace(/^\[|\]$/g, '');
    if (!trimmed) {
      return {
        valid: false,
        error:
          'Provide a Search Bounding Box as [south, west, north, east] (e.g., [23.70, 90.30, 23.90, 90.50]).',
      };
    }
    nums = trimmed.split(/[\s,]+/).filter(Boolean).map((v) => Number(v));
  } else {
    return {
      valid: false,
      error:
        'Provide a Search Bounding Box as [south, west, north, east] (e.g., [23.70, 90.30, 23.90, 90.50]).',
    };
  }

  if (nums.length !== 4 || nums.some((n) => !Number.isFinite(n))) {
    return {
      valid: false,
      error:
        'Bounding box must contain 4 valid numbers: [south, west, north, east].',
    };
  }

  const [south, west, north, east] = nums;

  if (south < -90 || south > 90 || north < -90 || north > 90) {
    return {
      valid: false,
      error: 'Bounding box latitudes must be between -90 and 90.',
    };
  }

  if (west < -180 || west > 180 || east < -180 || east > 180) {
    return {
      valid: false,
      error: 'Bounding box longitudes must be between -180 and 180.',
    };
  }

  if (south >= north) {
    return {
      valid: false,
      error: 'Bounding box south latitude must be strictly less than north latitude.',
    };
  }

  if (west >= east) {
    return {
      valid: false,
      error: 'Bounding box west longitude must be strictly less than east longitude.',
    };
  }

  const latSpan = north - south;
  const lonSpan = east - west;
  if (
    latSpan > MAX_OVERPASS_BBOX_SPAN_DEG ||
    lonSpan > MAX_OVERPASS_BBOX_SPAN_DEG
  ) {
    return {
      valid: false,
      error: `Bounding box span (${latSpan.toFixed(2)}° × ${lonSpan.toFixed(2)}°) exceeds the ${MAX_OVERPASS_BBOX_SPAN_DEG}° maximum for Overpass queries. Draw a tighter search box.`,
    };
  }

  return {
    valid: true,
    bbox: [
      Number(south.toFixed(6)),
      Number(west.toFixed(6)),
      Number(north.toFixed(6)),
      Number(east.toFixed(6)),
    ],
  };
}

/**
 * Normalizes feature inputs from a GeoIntel JSON string, `{ features, country_hint }` object,
 * string array, or comma-separated text.
 */
export function parseOverpassFeaturesInput(raw: unknown): {
  features: string[];
  countryHint: string | null;
} {
  if (Array.isArray(raw)) {
    const features = raw
      .filter((v): v is string => typeof v === 'string')
      .map((v) => v.trim())
      .filter(Boolean);
    return { features: Array.from(new Set(features)), countryHint: null };
  }

  if (raw && typeof raw === 'object') {
    const rec = raw as Record<string, unknown>;
    if (Array.isArray(rec.features)) {
      const features = rec.features
        .filter((v): v is string => typeof v === 'string')
        .map((v) => v.trim())
        .filter(Boolean);
      const hint = rec.country_hint ?? rec.countryHint;
      return {
        features: Array.from(new Set(features)),
        countryHint: typeof hint === 'string' && hint.trim() ? hint.trim() : null,
      };
    }
  }

  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) return { features: [], countryHint: null };

    if (trimmed.includes('{') || trimmed.includes('[')) {
      const structured = parseGeoIntelStructuredResponse(trimmed);
      if (structured.features.length > 0) {
        return {
          features: structured.features,
          countryHint: structured.country_hint,
        };
      }
      try {
        const arr = JSON.parse(trimmed);
        if (Array.isArray(arr)) {
          return parseOverpassFeaturesInput(arr);
        }
      } catch {
        // Fall through to comma-split
      }
    }

    const parts = trimmed
      .split(/[,;\r\n]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    return { features: Array.from(new Set(parts)), countryHint: null };
  }

  return { features: [], countryHint: null };
}

interface FeatureTagGroup {
  key: string;
  selectors: string[];
  isAnchorLinear: boolean;
}

/**
 * Translates a natural-language GEOINT feature phrase (e.g., `"arched bridge"`, `"river"`, `"high-rise"`)
 * into canonical Overpass QL tag selectors (`["bridge"]`, `["waterway"]`, etc.).
 */
export function mapFeatureToOverpassGroup(rawFeature: string): FeatureTagGroup | null {
  const lower = rawFeature.trim().toLowerCase();
  if (!lower) return null;

  if (
    lower.includes('bridge') ||
    lower.includes('flyover') ||
    lower.includes('viaduct') ||
    lower.includes('overpass')
  ) {
    return {
      key: 'bridge',
      selectors: ['["bridge"]', '["man_made"="bridge"]'],
      isAnchorLinear: false,
    };
  }

  if (
    lower.includes('river') ||
    lower.includes('canal') ||
    lower.includes('waterway') ||
    lower.includes('stream') ||
    lower.includes('creek') ||
    lower.includes('lake') ||
    lower.includes('water') ||
    lower.includes('pond')
  ) {
    return {
      key: 'waterway',
      selectors: ['["waterway"]', '["natural"="water"]'],
      isAnchorLinear: true,
    };
  }

  if (
    lower.includes('high-rise') ||
    lower.includes('highrise') ||
    lower.includes('high rise') ||
    lower.includes('skyscraper') ||
    lower.includes('tall building') ||
    lower.includes('apartment')
  ) {
    return {
      key: 'highrise',
      selectors: [
        '["building"="apartments"]',
        '["building"="commercial"]',
        '["building:levels"~"^([6-9]|[1-9][0-9])$"]',
      ],
      isAnchorLinear: false,
    };
  }

  if (lower.includes('mosque') || lower.includes('minaret') || lower.includes('masjid')) {
    return {
      key: 'mosque',
      selectors: [
        '["amenity"="place_of_worship"]["religion"="muslim"]',
        '["building"="mosque"]',
      ],
      isAnchorLinear: false,
    };
  }

  if (lower.includes('church') || lower.includes('cathedral') || lower.includes('chapel')) {
    return {
      key: 'church',
      selectors: [
        '["amenity"="place_of_worship"]["religion"="christian"]',
        '["building"="church"]',
      ],
      isAnchorLinear: false,
    };
  }

  if (lower.includes('temple') || lower.includes('mandir') || lower.includes('pagoda')) {
    return {
      key: 'temple',
      selectors: [
        '["amenity"="place_of_worship"]["religion"~"hindu|buddhist"]',
        '["building"="temple"]',
      ],
      isAnchorLinear: false,
    };
  }

  if (
    lower.includes('rail') ||
    lower.includes('train') ||
    lower.includes('metro') ||
    lower.includes('subway')
  ) {
    return {
      key: 'railway',
      selectors: ['["railway"~"rail|light_rail|subway|station|level_crossing"]'],
      isAnchorLinear: true,
    };
  }

  if (lower.includes('roundabout') || lower.includes('traffic circle')) {
    return {
      key: 'roundabout',
      selectors: ['["junction"="roundabout"]'],
      isAnchorLinear: false,
    };
  }

  if (
    lower.includes('highway') ||
    lower.includes('expressway') ||
    lower.includes('motorway') ||
    lower.includes('boulevard') ||
    lower.includes('main road')
  ) {
    return {
      key: 'highway',
      selectors: ['["highway"~"motorway|trunk|primary"]'],
      isAnchorLinear: true,
    };
  }

  if (
    lower.includes('tower') ||
    lower.includes('mast') ||
    lower.includes('antenna') ||
    lower.includes('cell')
  ) {
    return {
      key: 'tower',
      selectors: ['["man_made"~"tower|communications_tower|mast"]'],
      isAnchorLinear: false,
    };
  }

  if (
    lower.includes('power') ||
    lower.includes('pylon') ||
    lower.includes('substation')
  ) {
    return {
      key: 'power',
      selectors: ['["power"~"tower|substation|line"]'],
      isAnchorLinear: true,
    };
  }

  if (
    lower.includes('ferry') ||
    lower.includes('ghat') ||
    lower.includes('port') ||
    lower.includes('pier') ||
    lower.includes('dock') ||
    lower.includes('harbor')
  ) {
    return {
      key: 'ferry_port',
      selectors: [
        '["amenity"="ferry_terminal"]',
        '["man_made"="pier"]',
        '["industrial"="port"]',
      ],
      isAnchorLinear: false,
    };
  }

  if (lower.includes('stadium') || lower.includes('park') || lower.includes('field')) {
    return {
      key: 'park_stadium',
      selectors: ['["leisure"~"park|stadium|pitch"]'],
      isAnchorLinear: false,
    };
  }

  if (lower.includes('hospital') || lower.includes('clinic')) {
    return {
      key: 'hospital',
      selectors: ['["amenity"~"hospital|clinic"]'],
      isAnchorLinear: false,
    };
  }

  if (
    lower.includes('school') ||
    lower.includes('university') ||
    lower.includes('college') ||
    lower.includes('campus')
  ) {
    return {
      key: 'education',
      selectors: ['["amenity"~"school|university|college"]'],
      isAnchorLinear: false,
    };
  }

  if (
    lower.includes('fuel') ||
    lower.includes('gas station') ||
    lower.includes('petrol') ||
    lower.includes('cng')
  ) {
    return {
      key: 'fuel',
      selectors: ['["amenity"="fuel"]'],
      isAnchorLinear: false,
    };
  }

  if (
    lower.includes('market') ||
    lower.includes('bazaar') ||
    lower.includes('mall')
  ) {
    return {
      key: 'market',
      selectors: ['["amenity"="marketplace"]', '["shop"="mall"]'],
      isAnchorLinear: false,
    };
  }

  if (lower.includes('airport') || lower.includes('runway') || lower.includes('helipad')) {
    return {
      key: 'aeroway',
      selectors: ['["aeroway"~"aerodrome|runway|helipad"]'],
      isAnchorLinear: false,
    };
  }

  if (lower.includes('building') || lower.includes('warehouse') || lower.includes('factory')) {
    return {
      key: 'building',
      selectors: ['["building"~"industrial|warehouse|commercial|yes"]'],
      isAnchorLinear: false,
    };
  }

  // Sanitized fallback regex search against common OSM descriptive tags
  const safeToken = lower.replace(/[^a-z0-9 _-]/g, '').trim();
  if (!safeToken) return null;
  return {
    key: `kw_${safeToken}`,
    selectors: [
      `["name"~"${safeToken}",i]`,
      `["amenity"~"${safeToken}",i]`,
      `["man_made"~"${safeToken}",i]`,
      `["historic"~"${safeToken}",i]`,
    ],
    isAnchorLinear: false,
  };
}

/**
 * Constructs an Overpass QL spatial-intersection query constrained strictly to `bbox`
 * (`[south, west, north, east]`), chaining multiple features with `(around.fPrev:radiusMeters)`.
 */
export function buildOverpassQlQuery(params: {
  features: string[];
  bbox: OverpassBoundingBox;
  radiusMeters?: number;
  maxResults?: number;
}): string {
  const { bbox } = params;
  const radius = Math.max(30, Math.min(params.radiusMeters ?? DEFAULT_OVERPASS_RADIUS_METERS, 1500));
  const limit = Math.max(1, Math.min(params.maxResults ?? MAX_OVERPASS_RESULTS, 100));

  const seenKeys = new Set<string>();
  const groups: FeatureTagGroup[] = [];
  for (const feat of params.features) {
    const group = mapFeatureToOverpassGroup(feat);
    if (group && !seenKeys.has(group.key)) {
      seenKeys.add(group.key);
      groups.push(group);
    }
  }

  if (groups.length === 0) {
    throw new OverpassGeoError(
      'Provide at least one searchable physical feature (e.g., "arched bridge", "river", "high-rise").',
      400,
      'EMPTY_FEATURES',
    );
  }

  // Place broad linear features (rivers, railways, highways) first so point structures
  // (bridges, mosques, high-rises) filter cleanly via `(around.f0:radius)`.
  const ordered = [
    ...groups.filter((g) => g.isAnchorLinear),
    ...groups.filter((g) => !g.isAnchorLinear),
  ].slice(0, 4);

  const [south, west, north, east] = bbox;
  const lines: string[] = [
    `[out:json][timeout:18][bbox:${south},${west},${north},${east}];`,
  ];

  ordered.forEach((group, idx) => {
    const setName = `f${idx}`;
    const aroundClause = idx === 0 ? '' : `(around.f${idx - 1}:${radius})`;
    lines.push('(');
    for (const sel of group.selectors) {
      lines.push(`  nwr${sel}${aroundClause};`);
    }
    lines.push(`)->.${setName};`);
  });

  const finalSet = `f${ordered.length - 1}`;
  lines.push(`.${finalSet} out center tags ${limit};`);
  return lines.join('\n');
}

/**
 * Parses an Overpass API JSON response into normalized `{ lat, lon, tags }` pins.
 */
export function parseOverpassApiResponse(
  payload: unknown,
  maxResults = MAX_OVERPASS_RESULTS,
): OverpassCandidatePin[] {
  if (!payload || typeof payload !== 'object') return [];
  const rec = payload as { elements?: unknown };
  if (!Array.isArray(rec.elements)) return [];

  const pins: OverpassCandidatePin[] = [];
  const seenCoords = new Set<string>();

  for (const rawEl of rec.elements) {
    if (pins.length >= maxResults) break;
    if (!rawEl || typeof rawEl !== 'object') continue;
    const el = rawEl as {
      lat?: unknown;
      lon?: unknown;
      center?: { lat?: unknown; lon?: unknown };
      bounds?: {
        minlat?: unknown;
        minlon?: unknown;
        maxlat?: unknown;
        maxlon?: unknown;
      };
      tags?: unknown;
    };

    let lat: number | null =
      typeof el.lat === 'number' && Number.isFinite(el.lat)
        ? el.lat
        : typeof el.center?.lat === 'number' && Number.isFinite(el.center.lat)
          ? el.center.lat
          : null;
    let lon: number | null =
      typeof el.lon === 'number' && Number.isFinite(el.lon)
        ? el.lon
        : typeof el.center?.lon === 'number' && Number.isFinite(el.center.lon)
          ? el.center.lon
          : null;

    if (
      (lat === null || lon === null) &&
      el.bounds &&
      typeof el.bounds.minlat === 'number' &&
      typeof el.bounds.maxlat === 'number' &&
      typeof el.bounds.minlon === 'number' &&
      typeof el.bounds.maxlon === 'number'
    ) {
      lat = (el.bounds.minlat + el.bounds.maxlat) / 2;
      lon = (el.bounds.minlon + el.bounds.maxlon) / 2;
    }

    if (
      lat === null ||
      lon === null ||
      lat < -90 ||
      lat > 90 ||
      lon < -180 ||
      lon > 180
    ) {
      continue;
    }

    const dedupeKey = `${lat.toFixed(4)},${lon.toFixed(4)}`;
    if (seenCoords.has(dedupeKey)) continue;
    seenCoords.add(dedupeKey);

    const tags: Record<string, string> = {};
    if (el.tags && typeof el.tags === 'object' && !Array.isArray(el.tags)) {
      for (const [k, v] of Object.entries(el.tags as Record<string, unknown>)) {
        if (typeof v === 'string' && v.trim()) {
          tags[k] = v.trim();
        } else if (typeof v === 'number' || typeof v === 'boolean') {
          tags[k] = String(v);
        }
      }
    }

    pins.push({
      lat: Number(lat.toFixed(6)),
      lon: Number(lon.toFixed(6)),
      tags,
    });
  }

  return pins;
}

/**
 * Executes an Overpass QL spatial search against the public Overpass interpreter endpoint.
 */
export async function executeOverpassSearch(params: {
  features: string[];
  bbox: OverpassBoundingBox;
  radiusMeters?: number;
  maxResults?: number;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<OverpassCandidatePin[]> {
  const bboxValidation = parseBoundingBoxInput(params.bbox);
  if (!bboxValidation.valid) {
    throw new OverpassGeoError(bboxValidation.error, 400, 'INVALID_BBOX');
  }

  const overpassQl = buildOverpassQlQuery({
    features: params.features,
    bbox: bboxValidation.bbox,
    radiusMeters: params.radiusMeters,
    maxResults: params.maxResults,
  });

  const timeoutMs = params.timeoutMs ?? 20_000;
  const fetchFn = params.fetchImpl ?? fetch;
  const endpoints = params.fetchImpl
    ? [OVERPASS_API_ENDPOINTS[0]]
    : [...OVERPASS_API_ENDPOINTS];

  let lastError: OverpassGeoError | null = null;

  for (const endpoint of endpoints) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    timer.unref?.();

    try {
      const response = await fetchFn(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
          Accept: 'application/json',
          'User-Agent': OVERPASS_USER_AGENT,
        },
        body: `data=${encodeURIComponent(overpassQl)}`,
        signal: controller.signal,
      });

      if (response.status === 429) {
        lastError = new OverpassGeoError(
          'Overpass API rate limit reached (HTTP 429). Wait a few seconds or narrow the bounding box.',
          429,
          'OVERPASS_RATE_LIMITED',
        );
        continue;
      }

      if (response.status === 504 || response.status === 502 || response.status === 503) {
        lastError = new OverpassGeoError(
          `Overpass API server busy or timed out (HTTP ${response.status}). Narrow your bounding box and retry.`,
          504,
          'OVERPASS_UPSTREAM_TIMEOUT',
        );
        continue;
      }

      if (!response.ok) {
        lastError = new OverpassGeoError(
          `Overpass API query failed (HTTP ${response.status}).`,
          response.status >= 400 && response.status < 500 ? 400 : 502,
          'OVERPASS_QUERY_FAILED',
        );
        if (endpoints.length > 1) continue;
        throw lastError;
      }

      const rawText = await response.text();
      let json: unknown = null;
      try {
        json = JSON.parse(rawText);
      } catch {
        // Some Overpass mirrors emit HTTP 200 XHTML pages on internal daemon errors
        const errMatch = /Error<\/strong>:\s*([^<]+)/i.exec(rawText);
        lastError = new OverpassGeoError(
          errMatch?.[1]
            ? `Overpass mirror error: ${errMatch[1].trim()}`
            : 'Overpass mirror returned non-JSON response.',
          502,
          'OVERPASS_MIRROR_ERROR',
        );
        continue;
      }

      if (
        json &&
        typeof json === 'object' &&
        'error' in json &&
        !('elements' in json)
      ) {
        const upstreamErr = String(
          (json as { error?: unknown }).error ?? 'Overpass mirror rejected request.',
        );
        lastError = new OverpassGeoError(
          `Overpass mirror error: ${upstreamErr}`,
          502,
          'OVERPASS_MIRROR_REJECTED',
        );
        continue;
      }

      return parseOverpassApiResponse(
        json,
        params.maxResults ?? MAX_OVERPASS_RESULTS,
      );
    } catch (error) {
      if (error instanceof OverpassGeoError) {
        throw error;
      }
      if (error instanceof Error && error.name === 'AbortError') {
        lastError = new OverpassGeoError(
          `Overpass query timed out after ${Math.round(timeoutMs / 1000)}s. Draw a smaller search bounding box.`,
          504,
          'OVERPASS_TIMEOUT',
        );
        continue;
      }
      lastError = new OverpassGeoError(
        error instanceof Error
          ? `Overpass query failed: ${error.message}`
          : 'Overpass query failed.',
        502,
        'OVERPASS_NETWORK_ERROR',
      );
    } finally {
      clearTimeout(timer);
    }
  }

  throw (
    lastError ??
    new OverpassGeoError('Overpass query failed.', 502, 'OVERPASS_QUERY_FAILED')
  );
}

/**
 * Frontend client helper calling `POST /api/geo/overpass`.
 */
export async function runBackendOverpassSearch(params: {
  features: string[];
  bbox: OverpassBoundingBox;
  countryHint?: string | null;
  fetchImpl?: typeof fetch;
}): Promise<OverpassCandidatePin[]> {
  const bboxCheck = parseBoundingBoxInput(params.bbox);
  if (!bboxCheck.valid) {
    throw new OverpassGeoError(bboxCheck.error, 400, 'INVALID_BBOX');
  }
  if (!params.features || params.features.length === 0) {
    throw new OverpassGeoError(
      'Enter or connect at least one physical feature from GeoIntelNode.',
      400,
      'EMPTY_FEATURES',
    );
  }

  const fetchFn = params.fetchImpl ?? fetch;
  const response = await fetchFn('/api/geo/overpass', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      features: params.features,
      bbox: bboxCheck.bbox,
      ...(params.countryHint ? { country_hint: params.countryHint } : {}),
    }),
  });

  let payload: unknown = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }

  if (!response.ok) {
    const errRec =
      payload && typeof payload === 'object'
        ? (payload as { error?: unknown; code?: unknown })
        : null;
    const msg =
      errRec && typeof errRec.error === 'string' && errRec.error.trim()
        ? errRec.error.trim()
        : `Overpass search failed (HTTP ${response.status}).`;
    const code =
      errRec && typeof errRec.code === 'string'
        ? errRec.code
        : 'OVERPASS_QUERY_FAILED';
    throw new OverpassGeoError(msg, response.status, code);
  }

  if (!Array.isArray(payload)) return [];
  return payload
    .filter(
      (p): p is { lat: number; lon: number; tags?: Record<string, string> } =>
        Boolean(
          p &&
            typeof p === 'object' &&
            typeof (p as { lat?: unknown }).lat === 'number' &&
            typeof (p as { lon?: unknown }).lon === 'number',
        ),
    )
    .map((p) => ({
      lat: p.lat,
      lon: p.lon,
      tags: p.tags && typeof p.tags === 'object' ? p.tags : {},
    }));
}
