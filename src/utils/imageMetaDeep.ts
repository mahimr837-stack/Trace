import { createHash } from 'node:crypto';
import ExifReader, { type ExpandedTags } from 'exifreader';
import type {
  DeepImageFileFacts,
  DeepImageHashes,
  DeepImageMetadata,
  DeepMetadataField,
  DeepMetadataGroups,
  DeepTagEntry,
  JpegJfifInfo,
  JpegSofInfo,
  JpegStructure,
  SocialSignature,
} from './imageMeta';

export type {
  DeepImageFileFacts,
  DeepImageHashes,
  DeepImageMetadata,
  DeepMetadataField,
  DeepMetadataGroups,
  DeepTagEntry,
  JpegJfifInfo,
  JpegSofInfo,
  JpegStructure,
  SocialSignature,
};

const MAX_TAG_VALUE_LENGTH = 500;
const MAX_XMP_FIELDS_IN_TABLE = 100;

const JFIF_SIGNATURE = Buffer.from('JFIF\0', 'ascii');
const EXIF_SIGNATURE = Buffer.from('Exif\0\0', 'ascii');
const XMP_SIGNATURE = Buffer.from('http://ns.adobe.com/xap/1.0/', 'ascii');
const ICC_SIGNATURE = Buffer.from('ICC_PROFILE', 'ascii');
const PHOTOSHOP_SIGNATURE = Buffer.from('Photoshop 3.0\0', 'ascii');

export function computeImageHashes(buffer: Buffer): DeepImageHashes {
  return {
    md5: createHash('md5').update(buffer).digest('hex'),
    sha1: createHash('sha1').update(buffer).digest('hex'),
    sha256: createHash('sha256').update(buffer).digest('hex'),
  };
}

export function formatRawHeaderHex(buffer: Buffer, maxBytes = 256): string {
  const slice = buffer.subarray(0, Math.max(0, maxBytes));
  if (slice.length === 0) return '';
  const lines: string[] = [];
  for (let i = 0; i < slice.length; i += 16) {
    const chunk = slice.subarray(i, Math.min(i + 16, slice.length));
    const hexParts: string[] = [];
    for (let j = 0; j < chunk.length; j += 1) {
      hexParts.push(chunk[j].toString(16).toUpperCase().padStart(2, '0'));
    }
    lines.push(hexParts.join(' '));
  }
  return lines.join('\n');
}

function bufferStartsWith(buf: Buffer, sig: Buffer): boolean {
  if (buf.length < sig.length) return false;
  return buf.subarray(0, sig.length).equals(sig);
}

function deriveResolutionUnit(code: number): string {
  if (code === 1) return 'dpi';
  if (code === 2) return 'dpcm';
  return 'None';
}

function deriveEncodingProcess(marker: number): {
  label: 'SOF0' | 'SOF1' | 'SOF2';
  encodingProcess: string;
} {
  if (marker === 0xc1) {
    return {
      label: 'SOF1',
      encodingProcess: 'Extended sequential DCT, Huffman coding',
    };
  }
  if (marker === 0xc2) {
    return {
      label: 'SOF2',
      encodingProcess: 'Progressive DCT, Huffman coding',
    };
  }
  return {
    label: 'SOF0',
    encodingProcess: 'Baseline DCT, Huffman coding',
  };
}

function deriveYCbCrSubSampling(
  colorComponents: number,
  samplingFactors: Array<{ id: number; h: number; v: number }>,
): string | null {
  if (colorComponents < 3 || samplingFactors.length < 2) return null;
  const c0 = samplingFactors[0];
  const c1 = samplingFactors[1];
  if (c1.h === 1 && c1.v === 1) {
    if (c0.h === 2 && c0.v === 2) return 'YCbCr4:2:0 (2 2)';
    if (c0.h === 2 && c0.v === 1) return 'YCbCr4:2:2 (2 1)';
    if (c0.h === 1 && c0.v === 1) return 'YCbCr4:4:4 (1 1)';
    if (c0.h === 1 && c0.v === 2) return 'YCbCr4:4:0 (1 2)';
    if (c0.h === 4 && c0.v === 1) return 'YCbCr4:1:1 (4 1)';
  }
  return `${c0.h}x${c0.v}`;
}

function parseApp13IptcBlocks(payload: Buffer): {
  hasPhotoshopIrb: boolean;
  iptcChunks: Buffer[];
} {
  if (!bufferStartsWith(payload, PHOTOSHOP_SIGNATURE)) {
    return { hasPhotoshopIrb: false, iptcChunks: [] };
  }

  const iptcChunks: Buffer[] = [];
  let pos = PHOTOSHOP_SIGNATURE.length;

  while (pos + 12 <= payload.length) {
    if (payload.subarray(pos, pos + 4).toString('ascii') !== '8BIM') {
      break;
    }
    const resourceId = payload.readUInt16BE(pos + 4);
    const nameLen = payload[pos + 6];
    const nameFieldLen = nameLen + 1 + ((nameLen + 1) % 2);
    const sizePos = pos + 6 + nameFieldLen;
    if (sizePos + 4 > payload.length) break;

    const dataSize = payload.readUInt32BE(sizePos);
    const dataStart = sizePos + 4;
    const dataEnd = dataStart + dataSize;
    if (dataEnd > payload.length) break;

    if (resourceId === 0x0404 && dataSize > 0) {
      iptcChunks.push(payload.subarray(dataStart, dataEnd));
    }

    const paddedDataSize = dataSize + (dataSize % 2);
    pos = dataStart + paddedDataSize;
  }

  return { hasPhotoshopIrb: true, iptcChunks };
}

/**
 * Manual JPEG byte-level marker parser (stops at SOS 0xDA).
 * Returns null if the buffer does not start with JPEG SOI (0xFFD8).
 */
export function parseJpegStructure(buffer: Buffer): {
  structure: JpegStructure;
  rawIptcBlock: Buffer | null;
} | null {
  if (buffer.length < 2 || buffer[0] !== 0xff || buffer[1] !== 0xd8) {
    return null;
  }

  let jfif: JpegJfifInfo | null = null;
  let hasExif = false;
  let hasXmp = false;
  let hasIcc = false;
  let hasPhotoshopIrb = false;
  const iptcChunks: Buffer[] = [];
  let sof: JpegSofInfo | null = null;
  const comments: string[] = [];
  let dqtCount = 0;
  let dhtCount = 0;
  let reachedSos = false;

  let offset = 2;
  while (offset < buffer.length) {
    if (buffer[offset] !== 0xff) {
      break;
    }
    // Skip consecutive 0xFF fill bytes
    while (offset < buffer.length && buffer[offset] === 0xff) {
      offset += 1;
    }
    if (offset >= buffer.length) break;

    const marker = buffer[offset];
    offset += 1;

    // EOI
    if (marker === 0xd9) {
      break;
    }
    // SOS — stop scanning marker table before entropy-coded image data
    if (marker === 0xda) {
      reachedSos = true;
      break;
    }
    // Standalone markers without a length field (0x00, TEM 0x01, RST0..RST7 0xD0..0xD7, SOI 0xD8)
    if (marker === 0x00 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) {
      continue;
    }

    if (offset + 2 > buffer.length) break;
    const segLen = buffer.readUInt16BE(offset);
    if (segLen < 2) break;

    const payloadStart = offset + 2;
    const payloadEnd = Math.min(buffer.length, offset + segLen);
    const payload = buffer.subarray(payloadStart, payloadEnd);
    offset += segLen;

    if (marker === 0xe0 && payload.length >= 14 && bufferStartsWith(payload, JFIF_SIGNATURE)) {
      const densityUnitsCode = payload[7];
      jfif = {
        version: `${payload[5]}.${String(payload[6]).padStart(2, '0')}`,
        densityUnitsCode,
        resolutionUnit: deriveResolutionUnit(densityUnitsCode),
        xResolution: payload.readUInt16BE(8),
        yResolution: payload.readUInt16BE(10),
        thumbnailWidth: payload[12],
        thumbnailHeight: payload[13],
      };
    } else if (marker === 0xe1) {
      if (bufferStartsWith(payload, EXIF_SIGNATURE)) {
        hasExif = true;
      } else if (bufferStartsWith(payload, XMP_SIGNATURE)) {
        hasXmp = true;
      }
    } else if (marker === 0xe2) {
      if (bufferStartsWith(payload, ICC_SIGNATURE)) {
        hasIcc = true;
      }
    } else if (marker === 0xed) {
      const parsedApp13 = parseApp13IptcBlocks(payload);
      if (parsedApp13.hasPhotoshopIrb) {
        hasPhotoshopIrb = true;
      }
      if (parsedApp13.iptcChunks.length > 0) {
        iptcChunks.push(...parsedApp13.iptcChunks);
      }
    } else if ((marker === 0xc0 || marker === 0xc1 || marker === 0xc2) && payload.length >= 6) {
      if (!sof) {
        const bitsPerSample = payload[0];
        const height = payload.readUInt16BE(1);
        const width = payload.readUInt16BE(3);
        const colorComponents = payload[5];
        const { label, encodingProcess } = deriveEncodingProcess(marker);

        const samplingFactors: Array<{ id: number; h: number; v: number }> = [];
        for (let i = 0; i < colorComponents; i += 1) {
          const compOffset = 6 + i * 3;
          if (compOffset + 2 >= payload.length) break;
          const id = payload[compOffset];
          const hv = payload[compOffset + 1];
          samplingFactors.push({
            id,
            h: (hv >> 4) & 0x0f,
            v: hv & 0x0f,
          });
        }

        sof = {
          marker: label,
          bitsPerSample,
          height,
          width,
          colorComponents,
          encodingProcess,
          yCbCrSubSampling: deriveYCbCrSubSampling(colorComponents, samplingFactors),
          samplingFactors,
        };
      }
    } else if (marker === 0xfe) {
      const text = payload.toString('utf8').replace(/\0/g, '').trim();
      if (text.length > 0) {
        comments.push(text);
      }
    } else if (marker === 0xdb) {
      dqtCount += 1;
    } else if (marker === 0xc4) {
      dhtCount += 1;
    }
  }

  const rawIptcBlock = iptcChunks.length > 0 ? Buffer.concat(iptcChunks) : null;

  return {
    structure: {
      isValidJpeg: true,
      jfif,
      hasExif,
      hasXmp,
      hasIcc,
      hasPhotoshopIrb,
      hasIptcBlock: rawIptcBlock !== null && rawIptcBlock.length > 0,
      iptcBlockSize: rawIptcBlock?.length ?? 0,
      sof,
      comments,
      dqtCount,
      dhtCount,
      reachedSos,
    },
    rawIptcBlock,
  };
}

function detectFileTypeAndDimensions(
  buffer: Buffer,
  jpegSof: JpegSofInfo | null,
  expanded: ExpandedTags,
): {
  fileType: string;
  mimeType: string;
  width: number | null;
  height: number | null;
} {
  let fileType = 'Unknown';
  let mimeType = 'application/octet-stream';
  let width: number | null = null;
  let height: number | null = null;

  if (buffer.length >= 2 && buffer[0] === 0xff && buffer[1] === 0xd8) {
    fileType = 'JPEG';
    mimeType = 'image/jpeg';
    if (jpegSof) {
      width = jpegSof.width > 0 ? jpegSof.width : null;
      height = jpegSof.height > 0 ? jpegSof.height : null;
    }
  } else if (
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
    fileType = 'PNG';
    mimeType = 'image/png';
    if (buffer.length >= 24) {
      const w = buffer.readUInt32BE(16);
      const h = buffer.readUInt32BE(20);
      width = w > 0 ? w : null;
      height = h > 0 ? h : null;
    }
  } else if (
    buffer.length >= 12 &&
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    fileType = 'WebP';
    mimeType = 'image/webp';
  } else if (
    buffer.length >= 6 &&
    (buffer.subarray(0, 6).toString('ascii') === 'GIF87a' ||
      buffer.subarray(0, 6).toString('ascii') === 'GIF89a')
  ) {
    fileType = 'GIF';
    mimeType = 'image/gif';
    if (buffer.length >= 10) {
      const w = buffer.readUInt16LE(6);
      const h = buffer.readUInt16LE(8);
      width = w > 0 ? w : null;
      height = h > 0 ? h : null;
    }
  }

  // Fallback to ExifReader dimensions when magic-byte header didn't supply them
  if (width === null) {
    const rawW =
      expanded.file?.['Image Width']?.value ??
      expanded.pngFile?.['Image Width']?.value ??
      (expanded.exif?.PixelXDimension as { value?: unknown } | undefined)?.value;
    if (typeof rawW === 'number' && Number.isFinite(rawW) && rawW > 0) {
      width = rawW;
    }
  }
  if (height === null) {
    const rawH =
      expanded.file?.['Image Height']?.value ??
      expanded.pngFile?.['Image Height']?.value ??
      (expanded.exif?.PixelYDimension as { value?: unknown } | undefined)?.value;
    if (typeof rawH === 'number' && Number.isFinite(rawH) && rawH > 0) {
      height = rawH;
    }
  }

  return { fileType, mimeType, width, height };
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
  iptcTags: DeepTagEntry[];
  exifTags: DeepTagEntry[];
  isValidJpeg: boolean;
  hasExif: boolean;
  hasIptcBlock: boolean;
}): {
  socialSignatures: SocialSignature[];
  socialOrigin: string | null;
  exifStripped: boolean;
} {
  const { iptcTags, exifTags, isValidJpeg, hasExif, hasIptcBlock } = params;
  const socialSignatures: SocialSignature[] = [];
  let socialOrigin: string | null = null;

  for (const entry of iptcTags) {
    if (entry.value.trim().startsWith('FBMD')) {
      const normalizedTag = entry.tag.replace(/[\s_-]+/g, '').toLowerCase();
      const evidence =
        normalizedTag === 'specialinstructions'
          ? 'IPTC SpecialInstructions starts with FBMD'
          : `IPTC ${entry.tag} starts with FBMD`;
      if (
        !socialSignatures.some(
          (sig) => sig.platform === 'facebook' && sig.evidence === evidence,
        )
      ) {
        socialSignatures.push({ platform: 'facebook', evidence });
      }
      socialOrigin = 'Facebook (re-encoded/stripped)';
    }
  }

  const exifStripped = isValidJpeg && !hasExif && exifTags.length === 0;
  // Also note stripped-EXIF + IPTC presence is reflected by exifStripped=true with hasIptcBlock / iptcTags.length > 0.
  void hasIptcBlock;

  return {
    socialSignatures,
    socialOrigin,
    exifStripped,
  };
}

function buildExifToolFields(params: {
  hashes: DeepImageHashes;
  fileFacts: DeepImageFileFacts;
  jpegStructure: JpegStructure | null;
  iptcDigest: string | null;
  groups: DeepMetadataGroups;
  rawHeaderHex: string;
}): DeepMetadataField[] {
  const { hashes, fileFacts, jpegStructure, iptcDigest, groups, rawHeaderHex } = params;
  const fields: DeepMetadataField[] = [];
  const push = (field: string, value: string | number | null | undefined) => {
    if (value === null || value === undefined) return;
    const str = String(value).trim();
    if (!str) return;
    fields.push({ field, value: str });
  };

  push('Checksum', hashes.md5);
  push('FileName', fileFacts.fileName);
  push('FileSize', `${fileFacts.fileSize} bytes`);
  push('FileType', fileFacts.fileType);
  push('MIMEType', fileFacts.mimeType);

  if (fileFacts.imageWidth !== null && fileFacts.imageHeight !== null) {
    push('ImageSize', `${fileFacts.imageWidth}x${fileFacts.imageHeight}`);
  }
  push('ImageWidth', fileFacts.imageWidth);
  if (fileFacts.megapixels !== null) {
    push('Megapixels', fileFacts.megapixels.toFixed(3));
  }
  push('ImageHeight', fileFacts.imageHeight);

  if (jpegStructure?.jfif) {
    push('JFIFVersion', jpegStructure.jfif.version);
    push('XResolution', jpegStructure.jfif.xResolution);
    push('YResolution', jpegStructure.jfif.yResolution);
    push('ResolutionUnit', jpegStructure.jfif.resolutionUnit);
  }
  if (jpegStructure?.sof) {
    push('BitsPerSample', jpegStructure.sof.bitsPerSample);
    push('ColorComponents', jpegStructure.sof.colorComponents);
    push('EncodingProcess', jpegStructure.sof.encodingProcess);
    push('YCbCrSubSampling', jpegStructure.sof.yCbCrSubSampling);
  }

  push('CurrentIPTCDigest', iptcDigest);

  for (const entry of groups.exif) {
    push(entry.tag, entry.value);
  }
  for (const entry of groups.iptc) {
    push(entry.tag, entry.value);
  }
  for (const entry of groups.xmp.slice(0, MAX_XMP_FIELDS_IN_TABLE)) {
    push(entry.tag, entry.value);
  }
  for (const entry of groups.icc) {
    push(entry.tag, entry.value);
  }

  push('RawHeaderHex', rawHeaderHex);

  return fields;
}

/**
 * ExifTool-grade deep forensic metadata extractor producing cryptographic hashes,
 * byte-level JPEG marker structure, full EXIF/IPTC/XMP/ICC/MPF/Photoshop/GPS/File
 * tag tables, IPTC digest, social-media signature detection, and raw header hex dump.
 */
export function extractDeepImageMetadata(
  buffer: Buffer,
  fileName?: string,
): DeepImageMetadata {
  const hashes = computeImageHashes(buffer);
  const parsedJpeg = parseJpegStructure(buffer);
  const jpegStructure = parsedJpeg?.structure ?? null;
  const rawIptcBlock = parsedJpeg?.rawIptcBlock ?? null;

  let expanded: ExpandedTags = {};
  try {
    expanded = ExifReader.load(buffer, { expanded: true });
  } catch {
    expanded = {};
  }
  const expandedAny = expanded as unknown as Record<string, unknown>;

  const { fileType, mimeType, width, height } = detectFileTypeAndDimensions(
    buffer,
    jpegStructure?.sof ?? null,
    expanded,
  );
  const megapixels =
    width !== null && height !== null
      ? Number(((width * height) / 1e6).toFixed(3))
      : null;

  const fileFacts: DeepImageFileFacts = {
    fileName: fileName?.trim() ? fileName.trim() : null,
    fileSize: buffer.length,
    fileType,
    mimeType,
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

  const { socialSignatures, socialOrigin, exifStripped } = detectSocialSignatures({
    iptcTags: groups.iptc,
    exifTags: groups.exif,
    isValidJpeg: Boolean(jpegStructure?.isValidJpeg),
    hasExif: Boolean(jpegStructure?.hasExif),
    hasIptcBlock: Boolean(jpegStructure?.hasIptcBlock),
  });

  const rawHeaderHex = formatRawHeaderHex(buffer, 256);

  const fields = buildExifToolFields({
    hashes,
    fileFacts,
    jpegStructure,
    iptcDigest,
    groups,
    rawHeaderHex,
  });

  return {
    hashes,
    fileFacts,
    jpegStructure,
    groups,
    iptcDigest,
    fields,
    socialSignatures,
    socialOrigin,
    exifStripped,
    rawHeaderHex,
  };
}
