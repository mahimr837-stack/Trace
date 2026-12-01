import ExifReader, { type ExpandedTags } from 'exifreader';

export interface ExtractedGpsMetadata {
  latitude: number;
  longitude: number;
  altitude: number | null;
  formatted: string;
  googleMapsUrl: string;
}

export interface ExtractedImageMetadata {
  gps: ExtractedGpsMetadata | null;
  timestamp: string | null;
  deviceMake: string | null;
  deviceModel: string | null;
  deviceLabel: string | null;
  software: string | null;
  dimensions: string | null;
  fileType: string | null;
  rawTags: Record<string, string>;
  tagCount: number;
}

function readTagDescription(tag: unknown): string | null {
  if (!tag || typeof tag !== 'object') return null;
  const rec = tag as { description?: unknown; value?: unknown };
  if (typeof rec.description === 'string' && rec.description.trim()) {
    return rec.description.trim();
  }
  if (typeof rec.description === 'number' && Number.isFinite(rec.description)) {
    return String(rec.description);
  }
  if (typeof rec.value === 'string' && rec.value.trim()) {
    return rec.value.trim();
  }
  if (typeof rec.value === 'number' && Number.isFinite(rec.value)) {
    return String(rec.value);
  }
  return null;
}

const SKIPPED_TAG_NAMES = new Set([
  'MakerNote',
  'UserComment',
  'Thumbnail',
  'ApplicationNotes',
  'ICC_Profile',
  'Padding',
  'OffsetSchema',
  'PrintIM',
  'image',
  'base64',
]);

function collectRawTags(tags: ExpandedTags): Record<string, string> {
  const raw: Record<string, string> = {};
  const sections: Array<[string, unknown]> = [
    ['EXIF', tags.exif],
    ['GPS', tags.gps],
    ['File', tags.file],
    ['PNG', tags.pngFile],
    ['XMP', tags.xmp],
    ['IPTC', tags.iptc],
  ];

  for (const [sectionName, group] of sections) {
    if (!group || typeof group !== 'object') continue;
    for (const [key, val] of Object.entries(group as Record<string, unknown>)) {
      if (SKIPPED_TAG_NAMES.has(key)) continue;
      if (sectionName === 'GPS' && (typeof val === 'number' || typeof val === 'string')) {
        raw[`GPS.${key}`] = String(val);
        continue;
      }
      const desc = readTagDescription(val);
      if (!desc) continue;
      // Avoid dumping huge binary/XML strings into the UI
      if (desc.length > 240) continue;
      // Skip non-printable binary gibberish
      if (/[\x00-\x08\x0E-\x1F]/.test(desc)) continue;
      raw[`${sectionName}.${key}`] = desc;
    }
  }

  return raw;
}

/**
 * Parses EXIF, GPS, XMP, IPTC, and file header metadata from raw image bytes using ExifReader.
 */
export function extractImageMetadataFromBuffer(
  input: ArrayBuffer | Uint8Array | Buffer,
): ExtractedImageMetadata {
  let tags: ExpandedTags = {};
  try {
    tags = ExifReader.load(input, { expanded: true });
  } catch {
    tags = {};
  }

  const deviceMake = readTagDescription(tags.exif?.Make);
  const deviceModel = readTagDescription(tags.exif?.Model);
  const deviceLabel =
    deviceMake && deviceModel
      ? deviceModel.toLowerCase().startsWith(deviceMake.toLowerCase())
        ? deviceModel
        : `${deviceMake} ${deviceModel}`
      : deviceModel ?? deviceMake ?? null;

  const timestamp =
    readTagDescription(tags.exif?.DateTimeOriginal) ??
    readTagDescription(tags.exif?.CreateDate) ??
    readTagDescription(tags.exif?.DateTimeDigitized) ??
    readTagDescription(tags.exif?.DateTime) ??
    readTagDescription(tags.xmp?.CreateDate) ??
    readTagDescription(tags.xmp?.ModifyDate) ??
    null;

  const software =
    readTagDescription(tags.exif?.Software) ??
    readTagDescription(tags.xmp?.CreatorTool) ??
    readTagDescription(
      (tags as unknown as { pngText?: Record<string, unknown> }).pngText
        ?.Software,
    ) ??
    null;

  const lat = tags.gps?.Latitude;
  const lng = tags.gps?.Longitude;
  const alt = tags.gps?.Altitude;
  const hasGps =
    typeof lat === 'number' &&
    Number.isFinite(lat) &&
    typeof lng === 'number' &&
    Number.isFinite(lng) &&
    lat >= -90 &&
    lat <= 90 &&
    lng >= -180 &&
    lng <= 180;

  const gps: ExtractedGpsMetadata | null = hasGps
    ? {
        latitude: Number(lat.toFixed(6)),
        longitude: Number(lng.toFixed(6)),
        altitude:
          typeof alt === 'number' && Number.isFinite(alt)
            ? Number(alt.toFixed(2))
            : null,
        formatted: `${lat.toFixed(6)}, ${lng.toFixed(6)}`,
        googleMapsUrl: `https://www.google.com/maps?q=${lat.toFixed(6)},${lng.toFixed(6)}`,
      }
    : null;

  const width =
    tags.file?.['Image Width']?.value ??
    tags.pngFile?.['Image Width']?.value ??
    (tags.exif?.PixelXDimension as { value?: unknown } | undefined)?.value;
  const height =
    tags.file?.['Image Height']?.value ??
    tags.pngFile?.['Image Height']?.value ??
    (tags.exif?.PixelYDimension as { value?: unknown } | undefined)?.value;
  const dimensions =
    typeof width === 'number' &&
    Number.isFinite(width) &&
    typeof height === 'number' &&
    Number.isFinite(height)
      ? `${width} × ${height}`
      : null;

  const fileType = tags.file?.FileType?.description ?? null;
  const rawTags = collectRawTags(tags);

  return {
    gps,
    timestamp,
    deviceMake,
    deviceModel,
    deviceLabel,
    software,
    dimensions,
    fileType,
    rawTags,
    tagCount: Object.keys(rawTags).length,
  };
}

/**
 * Formats extracted EXIF metadata into a concise OSINT prompt for LLM geolocation & context analysis.
 */
export function buildImageOsintAnalysisPrompt(params: {
  title: string;
  imageUrl?: string | null;
  metadata: ExtractedImageMetadata | null;
  includesVisualImage: boolean;
}): string {
  const { title, imageUrl, metadata, includesVisualImage } = params;
  const lines: string[] = [
    `Evidence Frame: ${title || 'Untitled Image'}`,
  ];

  if (imageUrl && /^https?:\/\//i.test(imageUrl)) {
    lines.push(`Source URL: ${imageUrl}`);
  }

  if (metadata) {
    lines.push('');
    lines.push('Extracted EXIF & File Metadata:');
    lines.push(`- Device: ${metadata.deviceLabel || 'Not present'}`);
    lines.push(`- Timestamp: ${metadata.timestamp || 'Not present'}`);
    lines.push(
      `- GPS Coordinates: ${metadata.gps ? `${metadata.gps.formatted}${metadata.gps.altitude !== null ? ` (alt ${metadata.gps.altitude}m)` : ''}` : 'Not present'}`,
    );
    lines.push(`- Software: ${metadata.software || 'Not present'}`);
    lines.push(`- Dimensions: ${metadata.dimensions || 'Unknown'}`);
    lines.push(`- File Type: ${metadata.fileType || 'Unknown'}`);

    const rawEntries = Object.entries(metadata.rawTags).slice(0, 40);
    if (rawEntries.length > 0) {
      lines.push('');
      lines.push('Additional Metadata Tags:');
      for (const [k, v] of rawEntries) {
        lines.push(`  ${k}: ${v}`);
      }
    }
  } else {
    lines.push('Extracted EXIF & File Metadata: None available.');
  }

  lines.push('');
  lines.push(
    includesVisualImage
      ? 'Analyze both the attached image and the extracted EXIF metadata to infer:'
      : 'Analyze the extracted EXIF metadata (and URL if provided) to infer:',
  );
  lines.push('1. Likely Location / Geolocation indicators (GPS, signage, architecture, environment, timezone clues)');
  lines.push('2. Likely Activity / Context (what is happening, subject details, environment)');
  lines.push('3. Provenance & Forensics notes (capture device, editing software, metadata stripping/anomalies)');
  lines.push('Keep the response structured, objective, and concise.');

  return lines.join('\n');
}

/**
 * Client helper that posts an image URL or base64 data URL to `/api/osint/image-meta`.
 */
export async function fetchImageOsintMetadata(params: {
  imageUrl?: string | null;
  imageBase64?: string | null;
  fetchImpl?: typeof fetch;
}): Promise<ExtractedImageMetadata> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 25_000);

  let res: Response;
  try {
    res = await fetchFn('/api/osint/image-meta', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        ...(params.imageUrl ? { imageUrl: params.imageUrl } : {}),
        ...(params.imageBase64 ? { imageBase64: params.imageBase64 } : {}),
      }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    if (isAbort) {
      throw new Error('EXIF extraction timed out after 25s.');
    }
    throw new Error(
      error instanceof Error
        ? `Network error extracting metadata: ${error.message}`
        : 'Network error extracting metadata.',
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
      'error' in json &&
      typeof (json as { error?: unknown }).error === 'string'
        ? (json as { error: string }).error
        : `EXIF extraction failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  if (!json || typeof json !== 'object') {
    throw new Error('Metadata endpoint returned an invalid response.');
  }

  const rec = json as Partial<ExtractedImageMetadata> & {
    metadata?: ExtractedImageMetadata;
  };
  return rec.metadata ?? (rec as ExtractedImageMetadata);
}
