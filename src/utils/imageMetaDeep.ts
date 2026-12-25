import { createHash } from 'node:crypto';
import ExifReader, { type ExpandedTags } from 'exifreader';
import type {
  ContainerStructure,
  DeepImageFileFacts,
  DeepImageHashes,
  DeepImageMetadata,
  DeepMetadataField,
  DeepMetadataGroups,
  DeepTagEntry,
  ImageFormat,
  IsobmffStructure,
  JpegStructure,
  SocialSignature,
  TiffStructure,
} from './imageMeta';
import { parseJpegStructure } from './jpegStructure';
import { parsePngStructure } from './pngStructure';
import { parseWebpStructure } from './webpStructure';
import { parseGifStructure } from './gifStructure';
import { parseBmpStructure } from './bmpStructure';

export type {
  ContainerStructure,
  DeepImageFileFacts,
  DeepImageHashes,
  DeepImageMetadata,
  DeepMetadataField,
  DeepMetadataGroups,
  DeepTagEntry,
  ImageFormat,
  IsobmffStructure,
  JpegStructure,
  SocialSignature,
  TiffStructure,
};
export {
  parseJpegStructure,
  parsePngStructure,
  parseWebpStructure,
  parseGifStructure,
  parseBmpStructure,
};

const MAX_TAG_VALUE_LENGTH = 500;
const MAX_XMP_FIELDS_IN_TABLE = 100;

const HEIC_BRANDS = new Set(['heic', 'heix', 'hevc', 'mif1', 'msf1']);
const AVIF_BRANDS = new Set(['avif', 'avis']);

const FORMAT_DISPLAY_META: Readonly<
  Record<ImageFormat, { label: string; mimeType: string }>
> = {
  jpeg: { label: 'JPEG', mimeType: 'image/jpeg' },
  png: { label: 'PNG', mimeType: 'image/png' },
  gif: { label: 'GIF', mimeType: 'image/gif' },
  bmp: { label: 'BMP', mimeType: 'image/bmp' },
  tiff: { label: 'TIFF', mimeType: 'image/tiff' },
  webp: { label: 'WebP', mimeType: 'image/webp' },
  heic: { label: 'HEIC', mimeType: 'image/heic' },
  avif: { label: 'AVIF', mimeType: 'image/avif' },
  unknown: { label: 'Unknown', mimeType: 'application/octet-stream' },
};

/**
 * Detects image container format strictly from magic bytes.
 */
export function detectImageFormat(buffer: Buffer): ImageFormat {
  if (!buffer || buffer.length < 2) return 'unknown';

  // JPEG: FF D8 FF
  if (
    buffer.length >= 3 &&
    buffer[0] === 0xff &&
    buffer[1] === 0xd8 &&
    buffer[2] === 0xff
  ) {
    return 'jpeg';
  }

  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buffer.length >= 8 &&
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return 'png';
  }

  // GIF: "GIF87a" or "GIF89a"
  if (buffer.length >= 6) {
    const gifSig = buffer.subarray(0, 6).toString('ascii');
    if (gifSig === 'GIF87a' || gifSig === 'GIF89a') {
      return 'gif';
    }
  }

  // BMP: 42 4D ("BM")
  if (buffer[0] === 0x42 && buffer[1] === 0x4d) {
    return 'bmp';
  }

  // TIFF: "II*\0" (LE) or "MM\0*" (BE)
  if (buffer.length >= 4) {
    const tiffSig = buffer.subarray(0, 4);
    if (
      (tiffSig[0] === 0x49 &&
        tiffSig[1] === 0x49 &&
        tiffSig[2] === 0x2a &&
        tiffSig[3] === 0x00) ||
      (tiffSig[0] === 0x4d &&
        tiffSig[1] === 0x4d &&
        tiffSig[2] === 0x00 &&
        tiffSig[3] === 0x2a)
    ) {
      return 'tiff';
    }
  }

  // WebP: "RIFF" + "WEBP"
  if (
    buffer.length >= 12 &&
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'webp';
  }

  // HEIC / AVIF: ISOBMFF ftyp box
  if (
    buffer.length >= 12 &&
    buffer.subarray(4, 8).toString('ascii') === 'ftyp'
  ) {
    const boxSize = buffer.readUInt32BE(0);
    const majorBrand = buffer
      .subarray(8, 12)
      .toString('ascii')
      .trim()
      .toLowerCase();

    if (AVIF_BRANDS.has(majorBrand)) return 'avif';
    if (majorBrand === 'heic' || majorBrand === 'heix' || majorBrand === 'hevc') {
      return 'heic';
    }

    // Check compatible brands if majorBrand is generic (mif1 / msf1)
    if (HEIC_BRANDS.has(majorBrand)) {
      const boxEnd = boxSize >= 16 ? Math.min(buffer.length, boxSize) : buffer.length;
      for (let pos = 16; pos + 4 <= boxEnd; pos += 4) {
        const brand = buffer
          .subarray(pos, pos + 4)
          .toString('ascii')
          .trim()
          .toLowerCase();
        if (AVIF_BRANDS.has(brand)) return 'avif';
      }
      return 'heic';
    }
  }

  return 'unknown';
}

export function parseTiffStructure(buffer: Buffer): TiffStructure | null {
  if (buffer.length < 8) return null;
  const isLE = buffer[0] === 0x49 && buffer[1] === 0x49 && buffer[2] === 0x2a && buffer[3] === 0x00;
  const isBE = buffer[0] === 0x4d && buffer[1] === 0x4d && buffer[2] === 0x00 && buffer[3] === 0x2a;
  if (!isLE && !isBE) return null;

  const readU16 = (off: number) => (isLE ? buffer.readUInt16LE(off) : buffer.readUInt16BE(off));
  const readU32 = (off: number) => (isLE ? buffer.readUInt32LE(off) : buffer.readUInt32BE(off));

  const firstIfdOffset = readU32(4);
  let ifdCount = 0;
  let cursor = firstIfdOffset;
  const visited = new Set<number>();

  while (cursor > 0 && cursor + 2 <= buffer.length && !visited.has(cursor) && ifdCount < 32) {
    visited.add(cursor);
    ifdCount += 1;
    const entryCount = readU16(cursor);
    const nextPtrOffset = cursor + 2 + entryCount * 12;
    if (nextPtrOffset + 4 > buffer.length) break;
    cursor = readU32(nextPtrOffset);
  }

  return {
    endian: isLE ? 'little' : 'big',
    firstIfdOffset,
    ifdCount,
  };
}

export function parseIsobmffStructure(buffer: Buffer): IsobmffStructure | null {
  if (buffer.length < 16 || buffer.subarray(4, 8).toString('ascii') !== 'ftyp') {
    return null;
  }
  const boxSize = buffer.readUInt32BE(0);
  const boxEnd = boxSize >= 16 ? Math.min(buffer.length, boxSize) : buffer.length;
  const majorBrand = buffer.subarray(8, 12).toString('ascii').trim();
  const minorVersion = buffer.readUInt32BE(12);
  const compatibleBrands: string[] = [];

  for (let pos = 16; pos + 4 <= boxEnd; pos += 4) {
    const brand = buffer.subarray(pos, pos + 4).toString('ascii').trim();
    if (brand && !compatibleBrands.includes(brand)) {
      compatibleBrands.push(brand);
    }
  }

  return {
    majorBrand,
    minorVersion,
    compatibleBrands,
    handledByExifReader: true,
  };
}

export function computeImageHashes(buffer: Buffer): DeepImageHashes {
  return {
    md5: createHash('md5').update(buffer).digest('hex'),
    sha1: createHash('sha1').update(buffer).digest('hex'),
    sha256: createHash('sha256').update(buffer).digest('hex'),
  };
}

/**
 * Formats first `maxBytes` bytes as uppercase space-separated hex, wrapped every 32 bytes.
 */
export function formatRawHeaderHex(buffer: Buffer, maxBytes = 256): string {
  const slice = buffer.subarray(0, Math.max(0, maxBytes));
  if (slice.length === 0) return '';
  const lines: string[] = [];
  for (let i = 0; i < slice.length; i += 32) {
    const chunk = slice.subarray(i, Math.min(i + 32, slice.length));
    const hexParts: string[] = [];
    for (let j = 0; j < chunk.length; j += 1) {
      hexParts.push(chunk[j].toString(16).toUpperCase().padStart(2, '0'));
    }
    lines.push(hexParts.join(' '));
  }
  return lines.join('\n');
}

function capString(raw: string, maxLen = MAX_TAG_VALUE_LENGTH): string {
  const cleaned = raw.replace(/\0/g, '').trim();
  if (cleaned.length <= maxLen) return cleaned;
  return `${cleaned.slice(0, maxLen - 3)}...`;
}

function stringifyTagValue(val: unknown): string {
  if (val === null || val === undefined) return '';

  if (Buffer.isBuffer(val)) {
    return capString(val.toString('hex').toUpperCase());
  }
  if (val instanceof Uint8Array) {
    return capString(Buffer.from(val).toString('hex').toUpperCase());
  }
  if (val instanceof ArrayBuffer) {
    return capString(Buffer.from(val).toString('hex').toUpperCase());
  }

  if (typeof val === 'string') return capString(val);
  if (typeof val === 'number') return Number.isFinite(val) ? String(val) : '';
  if (typeof val === 'boolean') return String(val);

  if (Array.isArray(val)) {
    const parts = val
      .map((item) => stringifyTagValue(item))
      .filter((s) => s.length > 0);
    return capString(parts.join(', '));
  }

  if (typeof val === 'object') {
    const rec = val as Record<string, unknown>;
    if (typeof rec.description === 'string' && rec.description.trim().length > 0) {
      return capString(rec.description);
    }
    if (typeof rec.description === 'number' && Number.isFinite(rec.description)) {
      return String(rec.description);
    }
    if ('value' in rec && rec.value !== undefined) {
      const inner = stringifyTagValue(rec.value);
      if (inner.length > 0) return inner;
    }
    try {
      return capString(JSON.stringify(rec));
    } catch {
      return '';
    }
  }

  return '';
}

function flattenTagGroup(group: unknown): DeepTagEntry[] {
  if (!group || typeof group !== 'object') return [];
  const entries: DeepTagEntry[] = [];
  for (const [tag, rawValue] of Object.entries(group as Record<string, unknown>)) {
    if (tag === 'MakerNote' || tag === 'base64') continue;
    const value = stringifyTagValue(rawValue);
    if (!value) continue;
    entries.push({ tag, value });
  }
  return entries;
}

export function detectSocialSignatures(params: {
  format: ImageFormat;
  iptcTags: DeepTagEntry[];
  exifTags: DeepTagEntry[];
  xmpTags?: DeepTagEntry[];
  hasExifContainerFlag: boolean;
  hasIptcBlock?: boolean;
}): {
  socialSignatures: SocialSignature[];
  socialOrigin: string | null;
  exifStripped: boolean;
} {
  const {
    format,
    iptcTags,
    exifTags,
    xmpTags = [],
    hasExifContainerFlag,
  } = params;
  const socialSignatures: SocialSignature[] = [];
  let specificOrigin: string | null = null;
  let sawFbmd = false;

  // 1. Check Software / CreatorTool across EXIF, XMP, and IPTC for WhatsApp / Instagram
  const softwareCandidates = [...exifTags, ...xmpTags, ...iptcTags].filter(
    (entry) => {
      const norm = entry.tag.replace(/[\s_-]+/g, '').toLowerCase();
      return norm === 'software' || norm === 'creatortool';
    },
  );
  for (const entry of softwareCandidates) {
    const valLower = entry.value.toLowerCase();
    if (valLower.includes('whatsapp')) {
      if (!socialSignatures.some((s) => s.platform === 'whatsapp')) {
        socialSignatures.push({
          platform: 'whatsapp',
          evidence: `${entry.tag} contains WhatsApp`,
        });
      }
      if (!specificOrigin) specificOrigin = 'WhatsApp';
    }
    if (valLower.includes('instagram')) {
      if (!socialSignatures.some((s) => s.platform === 'instagram')) {
        socialSignatures.push({
          platform: 'instagram',
          evidence: `${entry.tag} contains Instagram`,
        });
      }
      if (!specificOrigin) specificOrigin = 'Instagram';
    }
  }

  // 2. Check IPTC SpecialInstructions / Caption/Abstract (and any IPTC value) for Meta FBMD marker
  for (const entry of iptcTags) {
    if (entry.value.trim().startsWith('FBMD')) {
      sawFbmd = true;
      const normalizedTag = entry.tag.replace(/[\s/_-]+/g, '').toLowerCase();
      const evidence =
        normalizedTag === 'specialinstructions'
          ? 'IPTC SpecialInstructions starts with FBMD'
          : `IPTC ${entry.tag} starts with FBMD`;
      if (
        !socialSignatures.some(
          (sig) => sig.platform === 'meta' && sig.evidence === evidence,
        )
      ) {
        socialSignatures.push({ platform: 'meta', evidence });
      }
    }
  }

  const socialOrigin =
    specificOrigin ??
    (sawFbmd ? 'Meta property (Facebook/Instagram/WhatsApp)' : null);

  const exifStripped =
    (format === 'jpeg' || format === 'png') &&
    !hasExifContainerFlag &&
    exifTags.length === 0;

  return {
    socialSignatures,
    socialOrigin,
    exifStripped,
  };
}

function resolveDimensionsFromStructure(
  format: ImageFormat,
  structure: ContainerStructure,
  expanded: ExpandedTags,
): { width: number | null; height: number | null } {
  let width: number | null = null;
  let height: number | null = null;

  if (format === 'jpeg' && structure.jpeg?.sof) {
    width = structure.jpeg.sof.width > 0 ? structure.jpeg.sof.width : null;
    height = structure.jpeg.sof.height > 0 ? structure.jpeg.sof.height : null;
  } else if (format === 'png' && structure.png) {
    width = structure.png.width > 0 ? structure.png.width : null;
    height = structure.png.height > 0 ? structure.png.height : null;
  } else if (format === 'webp' && structure.webp) {
    if (structure.webp.vp8x) {
      width = structure.webp.vp8x.canvasWidth > 0 ? structure.webp.vp8x.canvasWidth : null;
      height = structure.webp.vp8x.canvasHeight > 0 ? structure.webp.vp8x.canvasHeight : null;
    } else if (structure.webp.vp8?.width && structure.webp.vp8?.height) {
      width = structure.webp.vp8.width;
      height = structure.webp.vp8.height;
    } else if (structure.webp.vp8l) {
      width = structure.webp.vp8l.width > 0 ? structure.webp.vp8l.width : null;
      height = structure.webp.vp8l.height > 0 ? structure.webp.vp8l.height : null;
    }
  } else if (format === 'gif' && structure.gif) {
    width = structure.gif.width > 0 ? structure.gif.width : null;
    height = structure.gif.height > 0 ? structure.gif.height : null;
  } else if (format === 'bmp' && structure.bmp) {
    width = structure.bmp.width > 0 ? structure.bmp.width : null;
    height = Math.abs(structure.bmp.height) > 0 ? Math.abs(structure.bmp.height) : null;
  }

  // Fallback to ExifReader dimensions for TIFF / HEIC / AVIF or missing headers
  if (width === null) {
    const rawW =
      expanded.file?.['Image Width']?.value ??
      expanded.pngFile?.['Image Width']?.value ??
      (expanded.exif?.PixelXDimension as { value?: unknown } | undefined)?.value ??
      (expanded.exif?.ImageWidth as { value?: unknown } | undefined)?.value;
    if (typeof rawW === 'number' && Number.isFinite(rawW) && rawW > 0) {
      width = rawW;
    }
  }
  if (height === null) {
    const rawH =
      expanded.file?.['Image Height']?.value ??
      expanded.pngFile?.['Image Height']?.value ??
      (expanded.exif?.PixelYDimension as { value?: unknown } | undefined)?.value ??
      (expanded.exif?.ImageLength as { value?: unknown } | undefined)?.value;
    if (typeof rawH === 'number' && Number.isFinite(rawH) && rawH > 0) {
      height = rawH;
    }
  }

  return { width, height };
}

function extractIccProfileName(
  iccTags: DeepTagEntry[],
  structure: ContainerStructure,
): string | null {
  const descEntry = iccTags.find((entry) => {
    const norm = entry.tag.replace(/[\s_-]+/g, '').toLowerCase();
    return norm === 'description' || norm === 'profiledescription';
  });
  if (descEntry?.value) return descEntry.value;
  if (structure.png?.iccProfile?.name) return structure.png.iccProfile.name;
  return null;
}

function buildUnifiedFields(params: {
  format: ImageFormat;
  hashes: DeepImageHashes;
  fileFacts: DeepImageFileFacts;
  structure: ContainerStructure;
  iptcDigest: string | null;
  groups: DeepMetadataGroups;
  rawHeaderHex: string;
}): DeepMetadataField[] {
  const { format, hashes, fileFacts, structure, iptcDigest, groups, rawHeaderHex } = params;
  const fields: DeepMetadataField[] = [];
  const push = (field: string, value: string | number | null | undefined) => {
    if (value === null || value === undefined) return;
    const str = String(value).trim();
    if (!str) return;
    fields.push({ field, value: str });
  };

  // 1. Format-level facts
  push('Checksum', hashes.md5);
  push('FileName', fileFacts.fileName);
  push('FileSize', `${fileFacts.fileSize} bytes`);
  push('FileType', fileFacts.fileType);
  push('MIMEType', fileFacts.mimeType);
  if (fileFacts.imageWidth !== null && fileFacts.imageHeight !== null) {
    push('ImageSize', `${fileFacts.imageWidth}x${fileFacts.imageHeight}`);
  }
  push('ImageWidth', fileFacts.imageWidth);
  push('ImageHeight', fileFacts.imageHeight);
  if (fileFacts.megapixels !== null) {
    push('Megapixels', fileFacts.megapixels.toFixed(3));
  }

  // 2. Format-specific structural fields
  if (format === 'jpeg' && structure.jpeg) {
    const jpeg = structure.jpeg;
    if (jpeg.jfif) {
      push('JFIFVersion', jpeg.jfif.version);
      push('XResolution', jpeg.jfif.xResolution);
      push('YResolution', jpeg.jfif.yResolution);
      push('ResolutionUnit', jpeg.jfif.resolutionUnit);
    }
    push('JFXXThumbnailFormat', jpeg.jfxxThumbnailFormat);
    if (jpeg.sof) {
      push('BitsPerSample', jpeg.sof.bitsPerSample);
      push('ColorComponents', jpeg.sof.colorComponents);
      push('EncodingProcess', jpeg.sof.encodingProcess);
      push('YCbCrSubSampling', jpeg.sof.yCbCrSubSampling);
    }
    push('DQTCount', jpeg.dqtCount);
    push('DHTCount', jpeg.dhtCount);
    if (jpeg.restartInterval !== null && jpeg.restartInterval !== undefined) {
      push('RestartInterval', jpeg.restartInterval);
    }
    if (jpeg.comments.length > 0) {
      push('Comment', jpeg.comments.join(' | '));
    }
    push('CurrentIPTCDigest', iptcDigest);
  } else if (format === 'png' && structure.png) {
    const png = structure.png;
    push('BitDepth', png.bitDepth);
    push('ColorType', png.colorType);
    push('Interlace', png.interlaceMethod);
    if (png.phys) {
      push(
        'pHYs',
        `${png.phys.pixelsPerUnitX}x${png.phys.pixelsPerUnitY} (${png.phys.unit})`,
      );
    }
    if (png.time) {
      push('tIME', png.time.formatted);
    }
    if (png.gamma !== null) {
      push('Gamma', png.gamma);
    }
    push('sRGBRendering', png.srgbIntent);
    if (png.iccProfile) {
      push('ICCProfileName', png.iccProfile.name);
    }
    push('IDATChunks', `${png.idatChunkCount} (${png.idatTotalBytes} bytes)`);
    if (png.textChunks.length > 0) {
      push(
        'TextChunks',
        capString(
          png.textChunks.map((c) => `${c.keyword}=${c.value}`).join(' | '),
        ),
      );
    }
  } else if (format === 'webp' && structure.webp) {
    const webp = structure.webp;
    if (webp.chunks.length > 0) {
      push('ChunkLayout', webp.chunks.join(' -> '));
    }
    if (webp.vp8x) {
      const enabled: string[] = [];
      if (webp.vp8x.icc) enabled.push('ICC');
      if (webp.vp8x.alpha) enabled.push('Alpha');
      if (webp.vp8x.exif) enabled.push('EXIF');
      if (webp.vp8x.xmp) enabled.push('XMP');
      if (webp.vp8x.animation) enabled.push('Animation');
      push(
        'VP8XFlags',
        enabled.length > 0 ? enabled.join(', ') : `0x${webp.vp8x.flagsByte.toString(16)}`,
      );
      push('CanvasSize', `${webp.vp8x.canvasWidth}x${webp.vp8x.canvasHeight}`);
    }
    if (webp.vp8) push('WebPCodec', 'VP8 (lossy)');
    if (webp.vp8l) push('WebPCodec', 'VP8L (lossless)');
    if (webp.hasAnim) push('AnimationFrames', webp.animationFrameCount);
    if (webp.exifSize > 0) push('EXIFChunkSize', `${webp.exifSize} bytes`);
    if (webp.xmpSize > 0) push('XMPChunkSize', `${webp.xmpSize} bytes`);
    if (webp.iccSize > 0) push('ICCPChunkSize', `${webp.iccSize} bytes`);
  } else if (format === 'gif' && structure.gif) {
    const gif = structure.gif;
    push('Version', gif.version);
    push('GlobalColorTable', gif.hasGlobalColorTable ? 'Yes' : 'No');
    if (gif.hasGlobalColorTable) push('ColorTableSize', gif.colorTableSize);
    if (gif.loopCount !== null) {
      push('LoopCount', gif.loopCount === 0 ? 'Infinite (0)' : gif.loopCount);
    }
    push('Frames', gif.frameCount);
    push('Comment', gif.commentText);
    if (gif.hasXmp) push('HasXMP', 'Yes');
  } else if (format === 'bmp' && structure.bmp) {
    const bmp = structure.bmp;
    push('DIBHeader', bmp.dibVersion);
    push('BitDepth', bmp.bitDepth);
    push('Compression', bmp.compression);
    push('Planes', bmp.planes);
    if (bmp.imageSize > 0) push('ImageDataSize', `${bmp.imageSize} bytes`);
    if (bmp.xPixelsPerMeter !== null) push('XPixelsPerMeter', bmp.xPixelsPerMeter);
    if (bmp.yPixelsPerMeter !== null) push('YPixelsPerMeter', bmp.yPixelsPerMeter);
    push('ColorSpace', bmp.colorSpace);
    if (bmp.hasEmbeddedIcc) push('EmbeddedICC', `${bmp.iccProfileSize} bytes`);
  } else if (format === 'tiff' && structure.tiff) {
    push('ByteOrder', structure.tiff.endian === 'little' ? 'Little-endian (II)' : 'Big-endian (MM)');
    push('IFDCount', structure.tiff.ifdCount);
    push('FirstIFDOffset', structure.tiff.firstIfdOffset);
  } else if ((format === 'heic' || format === 'avif') && (structure.heic || structure.avif)) {
    const iso = (structure.heic ?? structure.avif)!;
    push('MajorBrand', iso.majorBrand);
    push('MinorVersion', iso.minorVersion);
    if (iso.compatibleBrands.length > 0) {
      push('CompatibleBrands', iso.compatibleBrands.join(', '));
    }
  }

  // 3. Hashes
  push('SHA1', hashes.sha1);
  push('SHA256', hashes.sha256);

  // 4. EXIF, IPTC, XMP (capped), ICC (name only)
  for (const entry of groups.exif) {
    push(entry.tag, entry.value);
  }
  for (const entry of groups.iptc) {
    push(entry.tag, entry.value);
  }
  for (const entry of groups.xmp.slice(0, MAX_XMP_FIELDS_IN_TABLE)) {
    push(entry.tag, entry.value);
  }
  const iccName = extractIccProfileName(groups.icc, structure);
  push('ICCProfile', iccName);

  // 5. RawHeaderHex
  push('RawHeaderHex', rawHeaderHex);

  return fields;
}

/**
 * Multi-format ExifTool-grade deep forensic metadata extractor covering JPEG, PNG,
 * WebP, GIF, BMP, TIFF, HEIC, and AVIF containers.
 */
export function extractDeepImageMetadata(
  buffer: Buffer,
  fileName?: string,
): DeepImageMetadata {
  const format = detectImageFormat(buffer);
  const hashes = computeImageHashes(buffer);
  const structure: ContainerStructure = {};
  let rawIptcBlock: Buffer | null = null;
  let rawPngExifChunk: Buffer | null = null;

  if (format === 'jpeg') {
    const parsed = parseJpegStructure(buffer);
    if (parsed) {
      structure.jpeg = parsed.structure;
      rawIptcBlock = parsed.rawIptcBlock;
    }
  } else if (format === 'png') {
    const parsed = parsePngStructure(buffer);
    if (parsed) {
      structure.png = parsed.structure;
      rawPngExifChunk = parsed.rawExifChunk;
    }
  } else if (format === 'webp') {
    const parsed = parseWebpStructure(buffer);
    if (parsed) structure.webp = parsed;
  } else if (format === 'gif') {
    const parsed = parseGifStructure(buffer);
    if (parsed) structure.gif = parsed;
  } else if (format === 'bmp') {
    const parsed = parseBmpStructure(buffer);
    if (parsed) structure.bmp = parsed;
  } else if (format === 'tiff') {
    const parsed = parseTiffStructure(buffer);
    if (parsed) structure.tiff = parsed;
  } else if (format === 'heic' || format === 'avif') {
    const parsed = parseIsobmffStructure(buffer);
    if (parsed) structure[format] = parsed;
  }

  let expanded: ExpandedTags = {};
  try {
    expanded = ExifReader.load(buffer, { expanded: true });
  } catch {
    expanded = {};
  }

  // Fallback: if PNG has a raw eXIf chunk and ExifReader didn't populate expanded.exif, parse the chunk directly.
  if (
    rawPngExifChunk &&
    (!expanded.exif || Object.keys(expanded.exif).length === 0)
  ) {
    try {
      const exifOnly = ExifReader.load(rawPngExifChunk, { expanded: true });
      if (exifOnly.exif) {
        expanded = { ...expanded, exif: exifOnly.exif };
      }
      if (exifOnly.gps && !expanded.gps) {
        expanded = { ...expanded, gps: exifOnly.gps };
      }
    } catch {
      // ignore invalid standalone eXIf chunk
    }
  }

  const expandedAny = expanded as unknown as Record<string, unknown>;
  const { width, height } = resolveDimensionsFromStructure(
    format,
    structure,
    expanded,
  );
  const megapixels =
    width !== null && height !== null
      ? Number(((width * height) / 1e6).toFixed(3))
      : null;

  const formatMeta = FORMAT_DISPLAY_META[format];
  const fileFacts: DeepImageFileFacts = {
    fileName: fileName?.trim() ? fileName.trim() : null,
    fileSize: buffer.length,
    fileType: formatMeta.label,
    mimeType: formatMeta.mimeType,
    imageWidth: width,
    imageHeight: height,
    megapixels,
  };

  const groups: DeepMetadataGroups = {
    exif: flattenTagGroup(expanded.exif),
    iptc: flattenTagGroup(expanded.iptc),
    xmp: flattenTagGroup(expanded.xmp),
    icc: flattenTagGroup(expandedAny.icc),
    mpf: flattenTagGroup(expandedAny.mpf),
    photoshop: flattenTagGroup(expandedAny.photoshop),
    gps: flattenTagGroup(expanded.gps),
    file: flattenTagGroup(expanded.file ?? expanded.pngFile),
  };

  let iptcDigest: string | null = null;
  if (rawIptcBlock && rawIptcBlock.length > 0) {
    iptcDigest = createHash('md5').update(rawIptcBlock).digest('hex');
  } else if (groups.iptc.length > 0) {
    iptcDigest = createHash('md5').update(JSON.stringify(groups.iptc)).digest('hex');
  }

  const hasExifContainerFlag =
    format === 'jpeg'
      ? Boolean(structure.jpeg?.hasExif)
      : format === 'png'
        ? Boolean(structure.png?.hasExifChunk)
        : format === 'webp'
          ? Boolean(structure.webp?.hasExif)
          : groups.exif.length > 0;

  const { socialSignatures, socialOrigin, exifStripped } = detectSocialSignatures({
    format,
    iptcTags: groups.iptc,
    exifTags: groups.exif,
    xmpTags: groups.xmp,
    hasExifContainerFlag,
    hasIptcBlock: Boolean(structure.jpeg?.hasIptcBlock),
  });

  const rawHeaderHex = formatRawHeaderHex(buffer, 256);
  const fields = buildUnifiedFields({
    format,
    hashes,
    fileFacts,
    structure,
    iptcDigest,
    groups,
    rawHeaderHex,
  });

  return {
    format,
    hashes,
    fileFacts,
    structure,
    jpegStructure: structure.jpeg ?? null,
    groups,
    iptcDigest,
    fields,
    socialSignatures,
    socialOrigin,
    exifStripped,
    rawHeaderHex,
  };
}
