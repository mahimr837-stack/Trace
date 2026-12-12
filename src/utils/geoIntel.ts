export const GEOINTEL_CATEGORIES = [
  'Architecture',
  'Vegetation',
  'Sun/Shadows',
  'License Plates',
  'Signage/Text',
  'Infrastructure',
] as const;

export type GeoIntelCategory = (typeof GEOINTEL_CATEGORIES)[number];

export const GEOINTEL_SYSTEM_PROMPT =
  'You are a GEOINT analyst. Analyze this image and extract physical, searchable OpenStreetMap geolocation features and a country hint if identifiable. Do not include markdown fences or prose. Output STRICT JSON ONLY matching this exact format: { "features": ["arched bridge", "river", "high-rise"], "country_hint": "Bangladesh" }';

export interface GeoIntelClue {
  category: string;
  observation: string;
}

export interface GeoIntelStructuredPayload {
  features: string[];
  country_hint: string | null;
  clues: GeoIntelClue[];
  normalizedJson: string;
}

export function buildGeoIntelUserPrompt(imageTitle?: string | null): string {
  const titleHint = imageTitle?.trim()
    ? `Image Title: "${imageTitle.trim()}"`
    : 'Analyze the attached image.';
  return [
    titleHint,
    'Identify physical structures, terrain, waterways, road geometry, landmarks, and architectural features searchable in OpenStreetMap.',
    'Return ONLY a strict JSON object with keys "features" (array of concise lowercase feature strings) and "country_hint" (country name string or null), for example:',
    '{ "features": ["arched bridge", "river", "high-rise"], "country_hint": "Bangladesh" }',
  ].join('\n');
}

function normalizeCategoryName(raw: string): string {
  const cleaned = raw.trim().toLowerCase().replace(/[_-]+/g, ' ');
  if (cleaned.includes('arch') || cleaned.includes('build')) {
    return 'Architecture';
  }
  if (
    cleaned.includes('veg') ||
    cleaned.includes('flora') ||
    cleaned.includes('tree')
  ) {
    return 'Vegetation';
  }
  if (
    cleaned.includes('sun') ||
    cleaned.includes('shadow') ||
    cleaned.includes('solar')
  ) {
    return 'Sun/Shadows';
  }
  if (cleaned.includes('plate') || cleaned.includes('vehicle')) {
    return 'License Plates';
  }
  if (
    cleaned.includes('sign') ||
    cleaned.includes('text') ||
    cleaned.includes('lang')
  ) {
    return 'Signage/Text';
  }
  if (
    cleaned.includes('infra') ||
    cleaned.includes('road') ||
    cleaned.includes('utility') ||
    cleaned.includes('pole')
  ) {
    return 'Infrastructure';
  }
  return raw.trim() || 'Observation';
}

function stripMarkdownFences(raw: string): string {
  const trimmed = raw.trim();
  const fenceMatch = /```(?:json)?\s*([\s\S]*?)```/i.exec(trimmed);
  return fenceMatch ? fenceMatch[1].trim() : trimmed;
}

function tryParseJsonCandidate(text: string): unknown | null {
  try {
    return JSON.parse(text);
  } catch {
    // Prefer object extraction first for { "features": [...], "country_hint": "..." }
    const firstBrace = text.indexOf('{');
    const lastBrace = text.lastIndexOf('}');
    if (firstBrace !== -1 && lastBrace > firstBrace) {
      try {
        return JSON.parse(text.slice(firstBrace, lastBrace + 1));
      } catch {
        // Fall through to array check
      }
    }
    const firstBracket = text.indexOf('[');
    const lastBracket = text.lastIndexOf(']');
    if (firstBracket !== -1 && lastBracket > firstBracket) {
      try {
        return JSON.parse(text.slice(firstBracket, lastBracket + 1));
      } catch {
        return null;
      }
    }
    return null;
  }
}

function extractClueFromObject(obj: Record<string, unknown>): GeoIntelClue | null {
  const rawCategory =
    obj.category ?? obj.Category ?? obj.type ?? obj.Type ?? obj.name ?? obj.key;
  const rawObservation =
    obj.observation ??
    obj.Observation ??
    obj.clue ??
    obj.Clue ??
    obj.description ??
    obj.details ??
    obj.detail ??
    obj.value ??
    obj.text ??
    obj.notes;

  if (typeof rawCategory === 'string' && typeof rawObservation === 'string') {
    const obs = rawObservation.trim();
    if (!obs) return null;
    return {
      category: normalizeCategoryName(rawCategory),
      observation: obs,
    };
  }

  const entries = Object.entries(obj).filter(
    ([k, val]) =>
      k !== 'country_hint' &&
      k !== 'countryHint' &&
      typeof val === 'string' &&
      val.trim().length > 0,
  );
  if (entries.length === 1) {
    const [k, v] = entries[0];
    return {
      category: normalizeCategoryName(k),
      observation: (v as string).trim(),
    };
  }

  return null;
}

function normalizeFeaturesList(items: unknown[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of items) {
    if (typeof item !== 'string') continue;
    const cleaned = item
      .replace(/[\r\n\t]+/g, ' ')
      .replace(/\s{2,}/g, ' ')
      .trim();
    if (!cleaned) continue;
    const lower = cleaned.toLowerCase();
    if (!seen.has(lower)) {
      seen.add(lower);
      out.push(cleaned);
    }
  }
  return out;
}

/**
 * Parses an LLM GEOINT response using JSON parsing with robust regex fallbacks,
 * extracting `{ features: string[], country_hint: string | null }` plus display clues.
 */
export function parseGeoIntelStructuredResponse(
  rawResponse: string,
): GeoIntelStructuredPayload {
  const cleaned = stripMarkdownFences(rawResponse);
  if (!cleaned) {
    return {
      features: [],
      country_hint: null,
      clues: [],
      normalizedJson: JSON.stringify({ features: [], country_hint: null }, null, 2),
    };
  }

  const parsed = tryParseJsonCandidate(cleaned);
  let features: string[] = [];
  let countryHint: string | null = null;
  let clues: GeoIntelClue[] = [];

  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    const rec = parsed as Record<string, unknown>;
    if (Array.isArray(rec.features)) {
      features = normalizeFeaturesList(rec.features);
    }
    const rawCountry = rec.country_hint ?? rec.countryHint ?? rec.country;
    if (typeof rawCountry === 'string' && rawCountry.trim()) {
      countryHint = rawCountry.trim();
    }
    if (Array.isArray(rec.clues)) {
      for (const item of rec.clues) {
        if (item && typeof item === 'object') {
          const c = extractClueFromObject(item as Record<string, unknown>);
          if (c) clues.push(c);
        }
      }
    }
  }

  // Regex fallback if the model emitted malformed JSON or surrounding commentary
  if (features.length === 0) {
    const featuresArrayMatch = /["']?features["']?\s*:\s*\[([\s\S]*?)\]/i.exec(
      cleaned,
    );
    if (featuresArrayMatch?.[1]) {
      const quotedItems: string[] = [];
      const itemRegex = /"([^"]+)"|'([^']+)'/g;
      let match: RegExpExecArray | null;
      while ((match = itemRegex.exec(featuresArrayMatch[1])) !== null) {
        const val = (match[1] ?? match[2] ?? '').trim();
        if (val) quotedItems.push(val);
      }
      features = normalizeFeaturesList(quotedItems);
    }
  }

  if (!countryHint) {
    const countryMatch =
      /["']?country_hint["']?\s*:\s*(?:"([^"]*)"|'([^']*)'|(null))/i.exec(
        cleaned,
      );
    if (countryMatch && !countryMatch[3]) {
      const candidate = (countryMatch[1] ?? countryMatch[2] ?? '').trim();
      if (candidate && candidate.toLowerCase() !== 'null') {
        countryHint = candidate;
      }
    }
  }

  // Legacy clue parsing fallback when older array/clue responses are encountered
  if (clues.length === 0) {
    if (features.length > 0) {
      clues = features.map((feat) => ({
        category: 'Feature',
        observation: feat,
      }));
      if (countryHint) {
        clues.push({
          category: 'Country Hint',
          observation: countryHint,
        });
      }
    } else {
      clues = parseGeoIntelCluesResponse(rawResponse);
      if (clues.length > 0 && features.length === 0) {
        features = normalizeFeaturesList(clues.map((c) => c.observation)).slice(
          0,
          8,
        );
      }
    }
  }

  const normalizedJson = JSON.stringify(
    {
      features,
      country_hint: countryHint,
    },
    null,
    2,
  );

  return {
    features,
    country_hint: countryHint,
    clues,
    normalizedJson,
  };
}

/**
 * Parses an LLM GEOINT JSON response (including `{ features, country_hint }`, fenced JSON arrays,
 * wrapped objects, or single-key category maps) into structured bullet items.
 */
export function parseGeoIntelCluesResponse(rawResponse: string): GeoIntelClue[] {
  const cleaned = stripMarkdownFences(rawResponse);
  if (!cleaned) return [];

  const parsed = tryParseJsonCandidate(cleaned);
  const clues: GeoIntelClue[] = [];

  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        const clue = extractClueFromObject(item as Record<string, unknown>);
        if (clue) clues.push(clue);
      } else if (typeof item === 'string' && item.trim()) {
        clues.push({ category: 'Observation', observation: item.trim() });
      }
    }
  } else if (parsed && typeof parsed === 'object') {
    const record = parsed as Record<string, unknown>;
    if (Array.isArray(record.features)) {
      for (const feat of normalizeFeaturesList(record.features)) {
        clues.push({ category: 'Feature', observation: feat });
      }
      const hint = record.country_hint ?? record.countryHint;
      if (typeof hint === 'string' && hint.trim()) {
        clues.push({ category: 'Country Hint', observation: hint.trim() });
      }
    } else if (Array.isArray(record.clues)) {
      for (const item of record.clues) {
        if (item && typeof item === 'object') {
          const clue = extractClueFromObject(item as Record<string, unknown>);
          if (clue) clues.push(clue);
        }
      }
    } else {
      for (const [key, val] of Object.entries(record)) {
        if (typeof val === 'string' && val.trim()) {
          clues.push({
            category: normalizeCategoryName(key),
            observation: val.trim(),
          });
        }
      }
    }
  }

  if (clues.length > 0) {
    return clues;
  }

  // Defensive fallback if model returned plain bulleted text instead of JSON
  return cleaned
    .split(/\r?\n/)
    .map((line) => line.replace(/^\s*(?:[-*•]|\d+[.)])\s*/, '').trim())
    .filter((line) => line.length > 0)
    .map((line) => {
      const colonIdx = line.indexOf(':');
      if (colonIdx > 1 && colonIdx < 32) {
        const cat = line.slice(0, colonIdx).replace(/\*\*/g, '').trim();
        const obs = line.slice(colonIdx + 1).trim();
        if (obs) {
          return {
            category: normalizeCategoryName(cat),
            observation: obs,
          };
        }
      }
      return {
        category: 'Observation',
        observation: line,
      };
    });
}
