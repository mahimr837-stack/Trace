import ExifReader, { type ExpandedTags } from 'exifreader';

export interface ExtractedGpsMetadata {
  latitude: number;
  longitude: number;
  altitude: number | null;
  formatted: string;
  googleMapsUrl: string;
}

export interface ImageMetadataCategories {
  EXIF: Record<string, string>;
  XMP: Record<string, string>;
  IPTC: Record<string, string>;
  ICC: Record<string, string>;
  Thumbnail: Record<string, string>;
}

export interface ExtractedXmpHighlights {
  creator: string | null;
  creatorTool: string | null;
  history: string | null;
}

export interface ExtractedIptcHighlights {
  headline: string | null;
  copyright: string | null;
  creator: string | null;
  location: string | null;
}

export type ImageFormat =
  | 'jpeg'
  | 'png'
  | 'gif'
  | 'bmp'
  | 'tiff'
  | 'webp'
  | 'heic'
  | 'avif'
  | 'unknown';

export interface DeepImageHashes {
  md5: string;
  sha1: string;
  sha256: string;
}

export interface DeepImageFileFacts {
  fileName: string | null;
  fileSize: number;
  fileType: string;
  mimeType: string;
  imageWidth: number | null;
  imageHeight: number | null;
  megapixels: number | null;
}

export interface JpegJfifInfo {
  version: string;
  densityUnitsCode: number;
  resolutionUnit: string;
  xResolution: number;
  yResolution: number;
  thumbnailWidth: number;
  thumbnailHeight: number;
}

export interface JpegSofInfo {
  marker: 'SOF0' | 'SOF1' | 'SOF2' | 'SOF3';
  bitsPerSample: number;
  height: number;
  width: number;
  colorComponents: number;
  encodingProcess: string;
  yCbCrSubSampling: string | null;
  samplingFactors: Array<{ id: number; h: number; v: number }>;
}

export interface JpegStructure {
  isValidJpeg: boolean;
  jfif: JpegJfifInfo | null;
  jfxxThumbnailFormat?: string | null;
  hasExif: boolean;
  hasXmp: boolean;
  hasIcc: boolean;
  hasPhotoshopIrb: boolean;
  hasIptcBlock: boolean;
  iptcBlockSize: number;
  sof: JpegSofInfo | null;
  comments: string[];
  dqtCount: number;
  dhtCount: number;
  restartInterval?: number | null;
  reachedSos: boolean;
}

export interface PngTextChunk {
  keyword: string;
  value: string;
}

export interface PngPhysInfo {
  pixelsPerUnitX: number;
  pixelsPerUnitY: number;
  unitCode: number;
  unit: string;
}

export interface PngTimeInfo {
  year: number;
  month: number;
  day: number;
  hour: number;
  minute: number;
  second: number;
  formatted: string;
}

export interface PngChrmInfo {
  whiteX: number;
  whiteY: number;
  redX: number;
  redY: number;
  greenX: number;
  greenY: number;
  blueX: number;
  blueY: number;
}

export interface PngStructure {
  width: number;
  height: number;
  bitDepth: number;
  colorTypeCode: number;
  colorType: string;
  compressionMethod: number;
  filterMethod: number;
  interlaceMethodCode: number;
  interlaceMethod: string;
  textChunks: PngTextChunk[];
  hasExifChunk: boolean;
  exifChunkSize: number;
  iccProfile: { name: string; compressedSize: number } | null;
  phys: PngPhysInfo | null;
  time: PngTimeInfo | null;
  gamma: number | null;
  chrm: PngChrmInfo | null;
  srgbIntent: string | null;
  presentChunks: {
    bKGD: boolean;
    tRNS: boolean;
    sBIT: boolean;
    PLTE: boolean;
  };
  idatChunkCount: number;
  idatTotalBytes: number;
  reachedIend: boolean;
}

export interface WebpStructure {
  riffSize: number;
  chunks: string[];
  vp8x: {
    flagsByte: number;
    icc: boolean;
    alpha: boolean;
    exif: boolean;
    xmp: boolean;
    animation: boolean;
    canvasWidth: number;
    canvasHeight: number;
  } | null;
  vp8: {
    frameTag: number;
    isKeyframe: boolean;
    width: number | null;
    height: number | null;
  } | null;
  vp8l: {
    width: number;
    height: number;
    hasAlpha: boolean;
  } | null;
  hasExif: boolean;
  exifSize: number;
  hasXmp: boolean;
  xmpSize: number;
  hasIcc: boolean;
  iccSize: number;
  hasAnim: boolean;
  animationFrameCount: number;
}

export interface GifStructure {
  version: 'GIF87a' | 'GIF89a';
  width: number;
  height: number;
  hasGlobalColorTable: boolean;
  colorResolution: number;
  sortFlag: boolean;
  colorTableSize: number;
  backgroundColorIndex: number;
  pixelAspectRatio: number;
  hasComment: boolean;
  comments: string[];
  commentText: string | null;
  loopCount: number | null;
  frameCount: number;
  hasXmp: boolean;
}

export interface BmpStructure {
  fileSizeHeader: number;
  pixelDataOffset: number;
  dibHeaderSize: number;
  dibVersion: string;
  width: number;
  height: number;
  planes: number;
  bitDepth: number;
  compressionCode: number;
  compression: string;
  imageSize: number;
  xPixelsPerMeter: number | null;
  yPixelsPerMeter: number | null;
  colorsUsed: number | null;
  colorsImportant: number | null;
  colorSpace: string | null;
  hasEmbeddedIcc: boolean;
  iccProfileSize: number;
}

export interface TiffStructure {
  endian: 'little' | 'big';
  firstIfdOffset: number;
  ifdCount: number;
}

export interface IsobmffStructure {
  majorBrand: string;
  minorVersion: number;
  compatibleBrands: string[];
  handledByExifReader: boolean;
}

export interface ContainerStructure {
  jpeg?: JpegStructure;
  png?: PngStructure;
  webp?: WebpStructure;
  gif?: GifStructure;
  bmp?: BmpStructure;
  tiff?: TiffStructure;
  heic?: IsobmffStructure;
  avif?: IsobmffStructure;
}

export interface DeepTagEntry {
  tag: string;
  value: string;
}

export interface DeepMetadataGroups {
  exif: DeepTagEntry[];
  iptc: DeepTagEntry[];
  xmp: DeepTagEntry[];
  icc: DeepTagEntry[];
  mpf: DeepTagEntry[];
  photoshop: DeepTagEntry[];
  gps: DeepTagEntry[];
  file: DeepTagEntry[];
}

export interface SocialSignature {
  platform: string;
  evidence: string;
}

export interface DeepMetadataField {
  field: string;
  value: string;
}

export interface DeepImageMetadata {
  format: ImageFormat;
  hashes: DeepImageHashes;
  fileFacts: DeepImageFileFacts;
  structure: ContainerStructure;
  jpegStructure: JpegStructure | null;
  groups: DeepMetadataGroups;
  iptcDigest: string | null;
  fields: DeepMetadataField[];
  socialSignatures: SocialSignature[];
  socialOrigin: string | null;
  exifStripped: boolean;
  rawHeaderHex: string;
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
  categories: ImageMetadataCategories;
  xmp: ExtractedXmpHighlights;
  iptc: ExtractedIptcHighlights;
  rawTags: Record<string, string>;
  tagCount: number;
  deep?: DeepImageMetadata;
}

function readTagDescription(tag: unknown): string | null {
  if (tag === null || tag === undefined) return null;
  if (typeof tag === 'string') {
    const trimmed = tag.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (typeof tag === 'number' && Number.isFinite(tag)) {
    return String(tag);
  }
  if (Array.isArray(tag)) {
    const parts = tag
      .map((item) => readTagDescription(item))
      .filter((v): v is string => Boolean(v));
    if (parts.length > 0) return parts.join(', ');
    return null;
  }
  if (typeof tag !== 'object') return null;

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
  if (Array.isArray(rec.value)) {
    const nested = rec.value
      .map((item) => readTagDescription(item))
      .filter((v): v is string => Boolean(v));
    if (nested.length > 0) return nested.join(', ');
  }
  return null;
}

/**
 * Formats XMP `History` (xmpMM:History) entries into a concise, readable summary
 * of editing software agents, actions, and timestamps.
 */
function readXmpHistory(tag: unknown): string | null {
  if (!tag || typeof tag !== 'object') return readTagDescription(tag);

  const rec = tag as { value?: unknown; description?: unknown };
  const rawList = Array.isArray(rec.value) ? rec.value : null;

  if (rawList && rawList.length > 0) {
    const summaries: string[] = [];
    for (const item of rawList.slice(0, 8)) {
      if (!item || typeof item !== 'object') continue;
      const entryObj =
        'value' in (item as Record<string, unknown>) &&
        typeof (item as { value?: unknown }).value === 'object' &&
        (item as { value?: unknown }).value !== null
          ? ((item as { value: Record<string, unknown> }).value)
          : (item as Record<string, unknown>);

      const action = readTagDescription(entryObj.action);
      const softwareAgent = readTagDescription(entryObj.softwareAgent);
      const when = readTagDescription(entryObj.when);

      const parts = [action, softwareAgent, when].filter(Boolean);
      if (parts.length > 0) {
        summaries.push(parts.join(' · '));
      }
    }
    if (summaries.length > 0) {
      return summaries.join(' | ');
    }
  }

  const desc = readTagDescription(rec.description ?? tag);
  if (!desc) return null;
  return desc.length > 240 ? `${desc.slice(0, 237)}...` : desc;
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
  'raw',
]);

function isSafeDisplayText(text: string, maxLen = 240): boolean {
  if (!text || text.length > maxLen) return false;
  if (/[\x00-\x08\x0E-\x1F]/.test(text)) return false;
  return true;
}

function collectSectionMap(
  group: unknown,
  options?: { maxLen?: number; customReader?: (key: string, val: unknown) => string | null },
): Record<string, string> {
  const out: Record<string, string> = {};
  if (!group || typeof group !== 'object') return out;
  const maxLen = options?.maxLen ?? 240;

  for (const [key, val] of Object.entries(group as Record<string, unknown>)) {
    if (SKIPPED_TAG_NAMES.has(key)) continue;
    const desc = options?.customReader
      ? options.customReader(key, val)
      : readTagDescription(val);
    if (!desc) continue;
    if (!isSafeDisplayText(desc, maxLen)) continue;
    out[key] = desc;
  }
  return out;
}

function collectThumbnailMap(thumbnailGroup: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (!thumbnailGroup || typeof thumbnailGroup !== 'object') return out;

  const rec = thumbnailGroup as Record<string, unknown>;
  if (typeof rec.type === 'string' && rec.type.trim()) {
    out.Type = rec.type.trim();
  }
  if (rec.image instanceof ArrayBuffer) {
    out.SizeBytes = String(rec.image.byteLength);
  } else if (ArrayBuffer.isView(rec.image)) {
    out.SizeBytes = String(rec.image.byteLength);
  }

  for (const [key, val] of Object.entries(rec)) {
    if (SKIPPED_TAG_NAMES.has(key) || key === 'type') continue;
    const desc = readTagDescription(val);
    if (desc && isSafeDisplayText(desc, 160)) {
      out[key] = desc;
    }
  }
  return out;
}

function lookupCaseInsensitive(
  group: unknown,
  candidateKeys: string[],
): unknown {
  if (!group || typeof group !== 'object') return undefined;
  const rec = group as Record<string, unknown>;
  for (const key of candidateKeys) {
    if (key in rec && rec[key] !== undefined) return rec[key];
  }
  const lowerMap = new Map<string, unknown>();
  for (const [k, v] of Object.entries(rec)) {
    lowerMap.set(k.toLowerCase(), v);
  }
  for (const key of candidateKeys) {
    const found = lowerMap.get(key.toLowerCase());
    if (found !== undefined) return found;
  }
  return undefined;
}

function createEmptyCategories(): ImageMetadataCategories {
  return {
    EXIF: {},
    XMP: {},
    IPTC: {},
    ICC: {},
    Thumbnail: {},
  };
}

/**
 * Deep forensic metadata parser extracting categorized EXIF, XMP, IPTC, ICC,
 * Thumbnail, GPS, and file chunk metadata from raw image bytes using ExifReader.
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

  const expandedAny = tags as unknown as Record<string, unknown>;
  const categories = createEmptyCategories();

  // 1. EXIF + GPS
  const exifTags = collectSectionMap(tags.exif);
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

  if (gps) {
    exifTags.GPSCoordinates = gps.formatted;
    if (gps.altitude !== null) {
      exifTags.GPSAltitude = `${gps.altitude} m`;
    }
  }
  categories.EXIF = exifTags;

  // 2. XMP / Adobe
  categories.XMP = collectSectionMap(tags.xmp, {
    maxLen: 320,
    customReader: (key, val) =>
      key.toLowerCase() === 'history'
        ? readXmpHistory(val)
        : readTagDescription(val),
  });

  // 3. IPTC
  categories.IPTC = collectSectionMap(tags.iptc, { maxLen: 320 });

  // 4. ICC Color Profile
  categories.ICC = collectSectionMap(expandedAny.icc, { maxLen: 200 });

  // 5. Embedded Thumbnail
  categories.Thumbnail = collectThumbnailMap(expandedAny.Thumbnail);

  // Core EXIF highlights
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
    readTagDescription(lookupCaseInsensitive(tags.xmp, ['DateCreated', 'CreateDate', 'ModifyDate'])) ??
    readTagDescription(lookupCaseInsensitive(tags.iptc, ['Date Created'])) ??
    null;

  // XMP / Adobe highlights
  const xmpCreator = readTagDescription(
    lookupCaseInsensitive(tags.xmp, ['creator', 'Creator', 'Artist', 'Author']),
  );
  const xmpCreatorTool = readTagDescription(
    lookupCaseInsensitive(tags.xmp, ['CreatorTool', 'Software']),
  );
  const xmpHistory = readXmpHistory(
    lookupCaseInsensitive(tags.xmp, ['History']),
  );

  const xmp: ExtractedXmpHighlights = {
    creator: xmpCreator,
    creatorTool: xmpCreatorTool,
    history: xmpHistory,
  };

  // IPTC highlights
  const iptcHeadline =
    readTagDescription(lookupCaseInsensitive(tags.iptc, ['Headline', 'Object Name'])) ??
    readTagDescription(lookupCaseInsensitive(tags.xmp, ['Headline'])) ??
    null;
  const iptcCopyright =
    readTagDescription(
      lookupCaseInsensitive(tags.iptc, ['Copyright Notice', 'Copyright']),
    ) ??
    readTagDescription(lookupCaseInsensitive(tags.xmp, ['rights', 'Copyright'])) ??
    readTagDescription(tags.exif?.Copyright) ??
    null;
  const iptcCreator =
    readTagDescription(
      lookupCaseInsensitive(tags.iptc, ['By-line', 'Creator', 'Credit']),
    ) ?? null;

  const locParts = [
    readTagDescription(lookupCaseInsensitive(tags.iptc, ['Sub-location', 'Location'])),
    readTagDescription(lookupCaseInsensitive(tags.iptc, ['City'])),
    readTagDescription(lookupCaseInsensitive(tags.iptc, ['Province/State', 'State'])),
    readTagDescription(
      lookupCaseInsensitive(tags.iptc, [
        'Country/Primary Location Name',
        'Country',
      ]),
    ),
  ].filter((v): v is string => Boolean(v));
  const iptcLocation = locParts.length > 0 ? locParts.join(', ') : null;

  const iptc: ExtractedIptcHighlights = {
    headline: iptcHeadline,
    copyright: iptcCopyright,
    creator: iptcCreator,
    location: iptcLocation,
  };

  const software =
    readTagDescription(tags.exif?.Software) ??
    xmpCreatorTool ??
    readTagDescription(
      (expandedAny.pngText as Record<string, unknown> | undefined)?.Software,
    ) ??
    null;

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

  // Aggregate rawTags across all categories + File/PNG/JFIF/RIFF chunks
  const rawTags: Record<string, string> = {};
  for (const [k, v] of Object.entries(categories.EXIF)) {
    rawTags[`EXIF.${k}`] = v;
  }
  for (const [k, v] of Object.entries(categories.XMP)) {
    rawTags[`XMP.${k}`] = v;
  }
  for (const [k, v] of Object.entries(categories.IPTC)) {
    rawTags[`IPTC.${k}`] = v;
  }
  for (const [k, v] of Object.entries(categories.ICC)) {
    rawTags[`ICC.${k}`] = v;
  }
  for (const [k, v] of Object.entries(categories.Thumbnail)) {
    rawTags[`Thumbnail.${k}`] = v;
  }

  const extraSections: Array<[string, unknown]> = [
    ['File', tags.file],
    ['PNG', tags.pngFile],
    ['PNGText', expandedAny.pngText],
    ['JFIF', expandedAny.jfif],
    ['RIFF', expandedAny.riff],
  ];
  for (const [sectionName, group] of extraSections) {
    const map = collectSectionMap(group);
    for (const [k, v] of Object.entries(map)) {
      rawTags[`${sectionName}.${k}`] = v;
    }
  }

  return {
    gps,
    timestamp,
    deviceMake,
    deviceModel,
    deviceLabel,
    software,
    dimensions,
    fileType,
    categories,
    xmp,
    iptc,
    rawTags,
    tagCount: Object.keys(rawTags).length,
  };
}

/**
 * Formats extracted EXIF/XMP/IPTC metadata into a concise OSINT prompt for LLM geolocation & context analysis.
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
    lines.push('Extracted EXIF, XMP, IPTC & File Metadata:');
    lines.push(`- Device: ${metadata.deviceLabel || 'Not present'}`);
    lines.push(`- Timestamp: ${metadata.timestamp || 'Not present'}`);
    lines.push(
      `- GPS Coordinates: ${metadata.gps ? `${metadata.gps.formatted}${metadata.gps.altitude !== null ? ` (alt ${metadata.gps.altitude}m)` : ''}` : 'Not present'}`,
    );
    lines.push(`- Software: ${metadata.software || 'Not present'}`);
    lines.push(`- Dimensions: ${metadata.dimensions || 'Unknown'}`);
    lines.push(`- File Type: ${metadata.fileType || 'Unknown'}`);

    if (metadata.xmp?.creator) {
      lines.push(`- XMP Creator: ${metadata.xmp.creator}`);
    }
    if (metadata.xmp?.creatorTool) {
      lines.push(`- XMP CreatorTool: ${metadata.xmp.creatorTool}`);
    }
    if (metadata.xmp?.history) {
      lines.push(`- XMP Editing History: ${metadata.xmp.history}`);
    }
    if (metadata.iptc?.headline) {
      lines.push(`- IPTC Headline: ${metadata.iptc.headline}`);
    }
    if (metadata.iptc?.copyright) {
      lines.push(`- IPTC Copyright: ${metadata.iptc.copyright}`);
    }
    if (metadata.iptc?.location) {
      lines.push(`- IPTC Location: ${metadata.iptc.location}`);
    }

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
      ? 'Analyze both the attached image and the extracted forensic metadata to infer:'
      : 'Analyze the extracted forensic metadata (and URL if provided) to infer:',
  );
  lines.push('1. Likely Location / Geolocation indicators (GPS, signage, architecture, environment, timezone clues)');
  lines.push('2. Likely Activity / Context (what is happening, subject details, environment)');
  lines.push('3. Provenance & Forensics notes (capture device, XMP/Adobe editing history, IPTC attribution, metadata stripping/anomalies)');
  lines.push('Keep the response structured, objective, and concise.');

  return lines.join('\n');
}

/**
 * Client helper that posts an image URL or base64 data URL to `/api/osint/image-meta`.
 */
export async function fetchImageOsintMetadata(params: {
  imageUrl?: string | null;
  imageBase64?: string | null;
  fileName?: string | null;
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
        ...(params.fileName ? { fileName: params.fileName } : {}),
      }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    if (isAbort) {
      throw new Error('Metadata extraction timed out after 25s.');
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
        : `Metadata extraction failed (HTTP ${res.status}).`;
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
