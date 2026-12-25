import type { WebpStructure } from './imageMeta';

function readUInt24LE(buf: Buffer, offset: number): number {
  return buf[offset] | (buf[offset + 1] << 8) | (buf[offset + 2] << 16);
}

/**
 * Parses WebP RIFF container chunks (VP8X, VP8, VP8L, EXIF, XMP, ICCP, ANIM/ANMF).
 * Returns null if the buffer is not a RIFF/WEBP container.
 */
export function parseWebpStructure(buffer: Buffer): WebpStructure | null {
  if (
    buffer.length < 12 ||
    buffer.subarray(0, 4).toString('ascii') !== 'RIFF' ||
    buffer.subarray(8, 12).toString('ascii') !== 'WEBP'
  ) {
    return null;
  }

  const riffSize = buffer.readUInt32LE(4);
  const chunks: string[] = [];
  let vp8x: WebpStructure['vp8x'] = null;
  let vp8: WebpStructure['vp8'] = null;
  let vp8l: WebpStructure['vp8l'] = null;
  let hasExif = false;
  let exifSize = 0;
  let hasXmp = false;
  let xmpSize = 0;
  let hasIcc = false;
  let iccSize = 0;
  let hasAnim = false;
  let animationFrameCount = 0;

  let offset = 12;
  while (offset + 8 <= buffer.length) {
    const fourCc = buffer.subarray(offset, offset + 4).toString('ascii');
    const chunkSize = buffer.readUInt32LE(offset + 4);
    const dataStart = offset + 8;
    const dataEnd = Math.min(buffer.length, dataStart + chunkSize);
    const payload = buffer.subarray(dataStart, dataEnd);
    chunks.push(fourCc);

    if (fourCc === 'VP8X' && payload.length >= 10) {
      const flagsByte = payload[0];
      vp8x = {
        flagsByte,
        icc: Boolean(flagsByte & (1 << 5)),
        alpha: Boolean(flagsByte & (1 << 4)),
        exif: Boolean(flagsByte & (1 << 3)),
        xmp: Boolean(flagsByte & (1 << 2)),
        animation: Boolean(flagsByte & (1 << 1)),
        canvasWidth: readUInt24LE(payload, 4) + 1,
        canvasHeight: readUInt24LE(payload, 7) + 1,
      };
      if (vp8x.exif) hasExif = true;
      if (vp8x.xmp) hasXmp = true;
      if (vp8x.icc) hasIcc = true;
      if (vp8x.animation) hasAnim = true;
    } else if (fourCc === 'VP8 ' && payload.length >= 3) {
      const frameTag = readUInt24LE(payload, 0);
      const isKeyframe = (frameTag & 0x01) === 0;
      let width: number | null = null;
      let height: number | null = null;
      if (
        isKeyframe &&
        payload.length >= 10 &&
        payload[3] === 0x9d &&
        payload[4] === 0x01 &&
        payload[5] === 0x2a
      ) {
        width = payload.readUInt16LE(6) & 0x3fff;
        height = payload.readUInt16LE(8) & 0x3fff;
      }
      vp8 = { frameTag, isKeyframe, width, height };
    } else if (fourCc === 'VP8L' && payload.length >= 5) {
      if (payload[0] === 0x2f) {
        const b1 = payload[1];
        const b2 = payload[2];
        const b3 = payload[3];
        const b4 = payload[4];
        const width = 1 + (b1 | ((b2 & 0x3f) << 8));
        const height = 1 + ((b2 >> 6) | (b3 << 2) | ((b4 & 0x0f) << 10));
        const hasAlpha = Boolean((b4 >> 4) & 0x01);
        vp8l = { width, height, hasAlpha };
      }
    } else if (fourCc === 'EXIF') {
      hasExif = true;
      exifSize += chunkSize;
    } else if (fourCc === 'XMP ') {
      hasXmp = true;
      xmpSize += chunkSize;
    } else if (fourCc === 'ICCP') {
      hasIcc = true;
      iccSize += chunkSize;
    } else if (fourCc === 'ANIM') {
      hasAnim = true;
    } else if (fourCc === 'ANMF') {
      hasAnim = true;
      animationFrameCount += 1;
    }

    const paddedSize = chunkSize + (chunkSize % 2);
    if (offset + 8 + paddedSize <= offset) break;
    offset = dataStart + paddedSize;
  }

  return {
    riffSize,
    chunks,
    vp8x,
    vp8,
    vp8l,
    hasExif,
    exifSize,
    hasXmp,
    xmpSize,
    hasIcc,
    iccSize,
    hasAnim,
    animationFrameCount,
  };
}
