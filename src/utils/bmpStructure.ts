import type { BmpStructure } from './imageMeta';

function mapBmpDibVersion(size: number): string {
  switch (size) {
    case 12:
      return 'BITMAPCOREHEADER';
    case 40:
      return 'BITMAPINFOHEADER';
    case 52:
      return 'BITMAPV2INFOHEADER';
    case 56:
      return 'BITMAPV3INFOHEADER';
    case 108:
      return 'BITMAPV4HEADER';
    case 124:
      return 'BITMAPV5HEADER';
    default:
      return `Unknown (${size} bytes)`;
  }
}

function mapBmpCompression(code: number): string {
  switch (code) {
    case 0:
      return 'None';
    case 1:
      return 'RLE8';
    case 2:
      return 'RLE4';
    case 3:
      return 'BITFIELDS';
    case 4:
      return 'JPEG';
    case 5:
      return 'PNG';
    default:
      return `Unknown (${code})`;
  }
}

function mapBmpColorSpace(code: number): string {
  if (code === 0x00000000) return 'LCS_CALIBRATED_RGB';
  if (code === 0x73524742) return 'sRGB';
  if (code === 0x57696e20) return 'Windows color space';
  if (code === 0x4c494e4b) return 'PROFILE_LINKED';
  if (code === 0x4d424544) return 'PROFILE_EMBEDDED';
  return `0x${code.toString(16).toUpperCase().padStart(8, '0')}`;
}

/**
 * Parses BMP file header (14 bytes) and DIB header (CORE / INFO / V4 / V5).
 * Returns null if the buffer does not start with "BM".
 */
export function parseBmpStructure(buffer: Buffer): BmpStructure | null {
  if (buffer.length < 26 || buffer[0] !== 0x42 || buffer[1] !== 0x4d) {
    return null;
  }

  const fileSizeHeader = buffer.readUInt32LE(2);
  const pixelDataOffset = buffer.readUInt32LE(10);
  const dibHeaderSize = buffer.readUInt32LE(14);
  const dibVersion = mapBmpDibVersion(dibHeaderSize);

  // BITMAPCOREHEADER (12 bytes)
  if (dibHeaderSize === 12) {
    const width = buffer.readUInt16LE(18);
    const height = buffer.readUInt16LE(20);
    const planes = buffer.readUInt16LE(22);
    const bitDepth = buffer.readUInt16LE(24);
    return {
      fileSizeHeader,
      pixelDataOffset,
      dibHeaderSize,
      dibVersion,
      width,
      height,
      planes,
      bitDepth,
      compressionCode: 0,
      compression: 'None',
      imageSize: 0,
      xPixelsPerMeter: null,
      yPixelsPerMeter: null,
      colorsUsed: null,
      colorsImportant: null,
      colorSpace: null,
      hasEmbeddedIcc: false,
      iccProfileSize: 0,
    };
  }

  if (buffer.length < 54) {
    return null;
  }

  const width = buffer.readInt32LE(18);
  const height = buffer.readInt32LE(22);
  const planes = buffer.readUInt16LE(26);
  const bitDepth = buffer.readUInt16LE(28);
  const compressionCode = buffer.readUInt32LE(30);
  const imageSize = buffer.readUInt32LE(34);
  const xPixelsPerMeter = buffer.readInt32LE(38);
  const yPixelsPerMeter = buffer.readInt32LE(42);
  const colorsUsed = buffer.readUInt32LE(46);
  const colorsImportant = buffer.readUInt32LE(50);

  let colorSpace: string | null = null;
  let hasEmbeddedIcc = false;
  let iccProfileSize = 0;

  if (dibHeaderSize >= 108 && buffer.length >= 14 + 60) {
    const csType = buffer.readUInt32LE(14 + 56);
    colorSpace = mapBmpColorSpace(csType);
  }
  if (dibHeaderSize >= 124 && buffer.length >= 14 + 120) {
    const profileSize = buffer.readUInt32LE(14 + 116);
    if (profileSize > 0) {
      hasEmbeddedIcc = true;
      iccProfileSize = profileSize;
    }
  }

  return {
    fileSizeHeader,
    pixelDataOffset,
    dibHeaderSize,
    dibVersion,
    width,
    height,
    planes,
    bitDepth,
    compressionCode,
    compression: mapBmpCompression(compressionCode),
    imageSize,
    xPixelsPerMeter,
    yPixelsPerMeter,
    colorsUsed,
    colorsImportant,
    colorSpace,
    hasEmbeddedIcc,
    iccProfileSize,
  };
}
