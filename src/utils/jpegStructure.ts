import type { JpegJfifInfo, JpegSofInfo, JpegStructure } from './imageMeta';

const JFIF_SIGNATURE = Buffer.from('JFIF\0', 'ascii');
const JFXX_SIGNATURE = Buffer.from('JFXX\0', 'ascii');
const EXIF_SIGNATURE = Buffer.from('Exif\0\0', 'ascii');
const XMP_SIGNATURE = Buffer.from('http://ns.adobe.com/xap/1.0/', 'ascii');
const ICC_SIGNATURE = Buffer.from('ICC_PROFILE', 'ascii');
const PHOTOSHOP_SIGNATURE = Buffer.from('Photoshop 3.0\0', 'ascii');

function bufferStartsWith(buf: Buffer, sig: Buffer): boolean {
  if (buf.length < sig.length) return false;
  return buf.subarray(0, sig.length).equals(sig);
}

function deriveResolutionUnit(code: number): string {
  if (code === 1) return 'dpi';
  if (code === 2) return 'dpcm';
  return 'None';
}

function deriveJfxxThumbnailFormat(code: number): string {
  if (code === 0x10) return 'JPEG';
  if (code === 0x11) return '1bpp paletted';
  if (code === 0x13) return '3bpp RGB';
  return `Unknown (0x${code.toString(16).toUpperCase()})`;
}

function deriveEncodingProcess(marker: number): {
  label: 'SOF0' | 'SOF1' | 'SOF2' | 'SOF3';
  encodingProcess: string;
} {
  if (marker === 0xc1) {
    return {
      label: 'SOF1',
      encodingProcess: 'Extended sequential DCT',
    };
  }
  if (marker === 0xc2) {
    return {
      label: 'SOF2',
      encodingProcess: 'Progressive DCT, Huffman coding',
    };
  }
  if (marker === 0xc3) {
    return {
      label: 'SOF3',
      encodingProcess: 'Lossless',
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
  if (colorComponents === 1) return 'Grayscale';
  if (samplingFactors.length === 0) return null;
  const c0 = samplingFactors[0];
  if (c0.h === 2 && c0.v === 2) return '4:2:0 (2 2)';
  if (c0.h === 2 && c0.v === 1) return '4:2:2';
  return '4:4:4';
}

function decodeCommentText(payload: Buffer): string {
  try {
    const decoder = new TextDecoder('utf-8', { fatal: true });
    return decoder.decode(payload).replace(/\0/g, '').trim();
  } catch {
    return payload.toString('latin1').replace(/\0/g, '').trim();
  }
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
 * Manual JPEG byte-level marker parser (stops at SOS 0xDA or EOI 0xD9).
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
  let jfxxThumbnailFormat: string | null = null;
  let hasExif = false;
  let hasXmp = false;
  let hasIcc = false;
  let hasPhotoshopIrb = false;
  const iptcChunks: Buffer[] = [];
  let sof: JpegSofInfo | null = null;
  const comments: string[] = [];
  let dqtCount = 0;
  let dhtCount = 0;
  let restartInterval: number | null = null;
  let reachedSos = false;

  let offset = 2;
  while (offset < buffer.length) {
    if (buffer[offset] !== 0xff) {
      break;
    }
    while (offset < buffer.length && buffer[offset] === 0xff) {
      offset += 1;
    }
    if (offset >= buffer.length) break;

    const marker = buffer[offset];
    offset += 1;

    if (marker === 0xd9) {
      break;
    }
    if (marker === 0xda) {
      reachedSos = true;
      break;
    }
    if (
      marker === 0x00 ||
      marker === 0x01 ||
      (marker >= 0xd0 && marker <= 0xd8)
    ) {
      continue;
    }

    if (offset + 2 > buffer.length) break;
    const segLen = buffer.readUInt16BE(offset);
    if (segLen < 2) break;

    const payloadStart = offset + 2;
    const payloadEnd = Math.min(buffer.length, offset + segLen);
    const payload = buffer.subarray(payloadStart, payloadEnd);
    offset += segLen;

    if (marker === 0xe0) {
      if (payload.length >= 14 && bufferStartsWith(payload, JFIF_SIGNATURE)) {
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
      } else if (
        payload.length >= 6 &&
        bufferStartsWith(payload, JFXX_SIGNATURE)
      ) {
        jfxxThumbnailFormat = deriveJfxxThumbnailFormat(payload[5]);
      }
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
    } else if (
      marker >= 0xc0 &&
      marker <= 0xc3 &&
      payload.length >= 6 &&
      !sof
    ) {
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
        yCbCrSubSampling: deriveYCbCrSubSampling(
          colorComponents,
          samplingFactors,
        ),
        samplingFactors,
      };
    } else if (marker === 0xdb) {
      dqtCount += 1;
    } else if (marker === 0xc4) {
      dhtCount += 1;
    } else if (marker === 0xdd && payload.length >= 2) {
      restartInterval = payload.readUInt16BE(0);
    } else if (marker === 0xfe) {
      const text = decodeCommentText(payload);
      if (text.length > 0) {
        comments.push(text);
      }
    }
  }

  const rawIptcBlock = iptcChunks.length > 0 ? Buffer.concat(iptcChunks) : null;

  return {
    structure: {
      isValidJpeg: true,
      jfif,
      jfxxThumbnailFormat,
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
      restartInterval,
      reachedSos,
    },
    rawIptcBlock,
  };
}
