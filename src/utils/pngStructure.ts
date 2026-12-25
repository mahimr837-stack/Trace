import { inflateSync } from 'node:zlib';
import type {
  PngChrmInfo,
  PngPhysInfo,
  PngStructure,
  PngTextChunk,
  PngTimeInfo,
} from './imageMeta';

const PNG_SIGNATURE = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
]);

function mapPngColorType(code: number): string {
  switch (code) {
    case 0:
      return 'Grayscale';
    case 2:
      return 'RGB';
    case 3:
      return 'Palette';
    case 4:
      return 'Grayscale+Alpha';
    case 6:
      return 'RGBA';
    default:
      return `Unknown (${code})`;
  }
}

function mapPngInterlace(code: number): string {
  if (code === 1) return 'Adam7';
  if (code === 0) return 'Noninterlaced';
  return `Unknown (${code})`;
}

function mapSrgbIntent(code: number): string {
  switch (code) {
    case 0:
      return 'Perceptual';
    case 1:
      return 'Relative colorimetric';
    case 2:
      return 'Saturation';
    case 3:
      return 'Absolute colorimetric';
    default:
      return `Unknown (${code})`;
  }
}

const PNG_MAX_INFLATE_BYTES = 256 * 1024;

function safeInflateUtf8(compressed: Buffer): string | null {
  try {
    return inflateSync(compressed, {
      maxOutputLength: PNG_MAX_INFLATE_BYTES,
    }).toString('utf8');
  } catch {
    return null;
  }
}

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

/**
 * Parses PNG chunk structure starting after the 8-byte PNG signature.
 * Returns null if the buffer does not start with a valid PNG signature.
 */
export function parsePngStructure(buffer: Buffer): {
  structure: PngStructure;
  rawExifChunk: Buffer | null;
} | null {
  if (
    buffer.length < PNG_SIGNATURE.length ||
    !buffer.subarray(0, PNG_SIGNATURE.length).equals(PNG_SIGNATURE)
  ) {
    return null;
  }

  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorTypeCode = 0;
  let compressionMethod = 0;
  let filterMethod = 0;
  let interlaceMethodCode = 0;

  const textChunks: PngTextChunk[] = [];
  let rawExifChunk: Buffer | null = null;
  let iccProfile: { name: string; compressedSize: number } | null = null;
  let phys: PngPhysInfo | null = null;
  let time: PngTimeInfo | null = null;
  let gamma: number | null = null;
  let chrm: PngChrmInfo | null = null;
  let srgbIntent: string | null = null;
  const presentChunks = {
    bKGD: false,
    tRNS: false,
    sBIT: false,
    PLTE: false,
  };
  let idatChunkCount = 0;
  let idatTotalBytes = 0;
  let reachedIend = false;

  let offset = PNG_SIGNATURE.length;
  while (offset + 8 <= buffer.length) {
    const length = buffer.readUInt32BE(offset);
    const type = buffer.subarray(offset + 4, offset + 8).toString('ascii');
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    if (dataEnd > buffer.length) {
      break;
    }

    const data = buffer.subarray(dataStart, dataEnd);
    // Advance past data + 4-byte CRC (CRC verification skipped)
    offset = dataEnd + 4;

    if (type === 'IHDR' && data.length >= 13) {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      bitDepth = data[8];
      colorTypeCode = data[9];
      compressionMethod = data[10];
      filterMethod = data[11];
      interlaceMethodCode = data[12];
    } else if (type === 'tEXt') {
      const nulIdx = data.indexOf(0);
      if (nulIdx > 0) {
        const keyword = data.subarray(0, nulIdx).toString('latin1').trim();
        const value = data.subarray(nulIdx + 1).toString('latin1').trim();
        if (keyword) {
          textChunks.push({ keyword, value });
        }
      }
    } else if (type === 'zTXt') {
      const nulIdx = data.indexOf(0);
      if (nulIdx > 0 && nulIdx + 2 <= data.length) {
        const keyword = data.subarray(0, nulIdx).toString('latin1').trim();
        const compMethod = data[nulIdx + 1];
        if (compMethod === 0) {
          const inflated = safeInflateUtf8(data.subarray(nulIdx + 2));
          if (keyword && inflated !== null) {
            textChunks.push({ keyword, value: inflated.trim() });
          }
        }
      }
    } else if (type === 'iTXt') {
      const nul1 = data.indexOf(0);
      if (nul1 > 0 && nul1 + 3 <= data.length) {
        const keyword = data.subarray(0, nul1).toString('utf8').trim();
        const compressionFlag = data[nul1 + 1];
        const compressionMethodItxt = data[nul1 + 2];
        const nul2 = data.indexOf(0, nul1 + 3);
        if (nul2 !== -1) {
          const nul3 = data.indexOf(0, nul2 + 1);
          if (nul3 !== -1) {
            const textBytes = data.subarray(nul3 + 1);
            let value: string | null = null;
            if (compressionFlag === 1 && compressionMethodItxt === 0) {
              value = safeInflateUtf8(textBytes);
            } else if (compressionFlag === 0) {
              value = textBytes.toString('utf8');
            }
            if (keyword && value !== null) {
              textChunks.push({ keyword, value: value.trim() });
            }
          }
        }
      }
    } else if (type === 'eXIf' && data.length > 0) {
      rawExifChunk = Buffer.from(data);
    } else if (type === 'iCCP') {
      const nulIdx = data.indexOf(0);
      if (nulIdx >= 0 && nulIdx + 2 <= data.length) {
        const name = data.subarray(0, nulIdx).toString('latin1').trim();
        const compressedSize = Math.max(0, data.length - (nulIdx + 2));
        iccProfile = { name: name || 'Embedded ICC', compressedSize };
      }
    } else if (type === 'pHYs' && data.length >= 9) {
      const pixelsPerUnitX = data.readUInt32BE(0);
      const pixelsPerUnitY = data.readUInt32BE(4);
      const unitCode = data[8];
      phys = {
        pixelsPerUnitX,
        pixelsPerUnitY,
        unitCode,
        unit: unitCode === 1 ? 'meter' : 'unknown',
      };
    } else if (type === 'tIME' && data.length >= 7) {
      const year = data.readUInt16BE(0);
      const month = data[2];
      const day = data[3];
      const hour = data[4];
      const minute = data[5];
      const second = data[6];
      time = {
        year,
        month,
        day,
        hour,
        minute,
        second,
        formatted: `${year}-${pad2(month)}-${pad2(day)} ${pad2(hour)}:${pad2(minute)}:${pad2(second)}`,
      };
    } else if (type === 'gAMA' && data.length >= 4) {
      gamma = Number((data.readUInt32BE(0) / 100000).toFixed(5));
    } else if (type === 'cHRM' && data.length >= 32) {
      const f = (idx: number) => Number((data.readUInt32BE(idx) / 100000).toFixed(5));
      chrm = {
        whiteX: f(0),
        whiteY: f(4),
        redX: f(8),
        redY: f(12),
        greenX: f(16),
        greenY: f(20),
        blueX: f(24),
        blueY: f(28),
      };
    } else if (type === 'sRGB' && data.length >= 1) {
      srgbIntent = mapSrgbIntent(data[0]);
    } else if (type === 'bKGD') {
      presentChunks.bKGD = true;
    } else if (type === 'tRNS') {
      presentChunks.tRNS = true;
    } else if (type === 'sBIT') {
      presentChunks.sBIT = true;
    } else if (type === 'PLTE') {
      presentChunks.PLTE = true;
    } else if (type === 'IDAT') {
      idatChunkCount += 1;
      idatTotalBytes += data.length;
    } else if (type === 'IEND') {
      reachedIend = true;
      break;
    }
  }

  return {
    structure: {
      width,
      height,
      bitDepth,
      colorTypeCode,
      colorType: mapPngColorType(colorTypeCode),
      compressionMethod,
      filterMethod,
      interlaceMethodCode,
      interlaceMethod: mapPngInterlace(interlaceMethodCode),
      textChunks,
      hasExifChunk: rawExifChunk !== null,
      exifChunkSize: rawExifChunk?.length ?? 0,
      iccProfile,
      phys,
      time,
      gamma,
      chrm,
      srgbIntent,
      presentChunks,
      idatChunkCount,
      idatTotalBytes,
      reachedIend,
    },
    rawExifChunk,
  };
}
