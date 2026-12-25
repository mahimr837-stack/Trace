import type { GifStructure } from './imageMeta';

function decodeGifText(buf: Buffer): string {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(buf).trim();
  } catch {
    return buf.toString('latin1').trim();
  }
}

function readSubBlocks(
  buffer: Buffer,
  startOffset: number,
): { data: Buffer; nextOffset: number } {
  const parts: Buffer[] = [];
  let offset = startOffset;
  while (offset < buffer.length) {
    const blockSize = buffer[offset];
    offset += 1;
    if (blockSize === 0) break;
    const end = Math.min(buffer.length, offset + blockSize);
    parts.push(buffer.subarray(offset, end));
    offset = end;
  }
  return {
    data: parts.length > 0 ? Buffer.concat(parts) : Buffer.alloc(0),
    nextOffset: offset,
  };
}

function skipSubBlocks(buffer: Buffer, startOffset: number): number {
  let offset = startOffset;
  while (offset < buffer.length) {
    const blockSize = buffer[offset];
    offset += 1;
    if (blockSize === 0) break;
    offset = Math.min(buffer.length, offset + blockSize);
  }
  return offset;
}

/**
 * Parses GIF87a / GIF89a header, Logical Screen Descriptor, extensions
 * (Graphic Control, Comment, NETSCAPE2.0 loop, XMP), image descriptors, and trailer.
 * Returns null if the buffer is not a valid GIF.
 */
export function parseGifStructure(buffer: Buffer): GifStructure | null {
  if (buffer.length < 13) return null;
  const sig = buffer.subarray(0, 6).toString('ascii');
  if (sig !== 'GIF87a' && sig !== 'GIF89a') {
    return null;
  }

  const width = buffer.readUInt16LE(6);
  const height = buffer.readUInt16LE(8);
  const packed = buffer[10];
  const hasGlobalColorTable = Boolean((packed >> 7) & 0x01);
  const colorResolution = ((packed >> 4) & 0x07) + 1;
  const sortFlag = Boolean((packed >> 3) & 0x01);
  const colorTableSize = hasGlobalColorTable ? 1 << ((packed & 0x07) + 1) : 0;
  const backgroundColorIndex = buffer[11];
  const pixelAspectRatio = buffer[12];

  let offset = 13;
  if (hasGlobalColorTable) {
    offset += colorTableSize * 3;
  }

  const comments: string[] = [];
  let loopCount: number | null = null;
  let frameCount = 0;
  let hasXmp = false;

  while (offset < buffer.length) {
    const introducer = buffer[offset];
    offset += 1;

    // Trailer (end of GIF stream)
    if (introducer === 0x3b) {
      break;
    }

    // Extension block
    if (introducer === 0x21) {
      if (offset >= buffer.length) break;
      const label = buffer[offset];
      offset += 1;

      if (label === 0xfe) {
        // Comment extension
        const { data, nextOffset } = readSubBlocks(buffer, offset);
        offset = nextOffset;
        const text = decodeGifText(data);
        if (text.length > 0) {
          comments.push(text);
        }
      } else if (label === 0xff) {
        // Application extension
        if (offset >= buffer.length) break;
        const appBlockSize = buffer[offset];
        offset += 1;
        const appEnd = Math.min(buffer.length, offset + appBlockSize);
        const appId = buffer.subarray(offset, appEnd).toString('ascii');
        offset = appEnd;

        const { data, nextOffset } = readSubBlocks(buffer, offset);
        offset = nextOffset;

        if (
          (appId === 'NETSCAPE2.0' || appId === 'ANIMEXTS1.0') &&
          data.length >= 3 &&
          data[0] === 0x01
        ) {
          loopCount = data.readUInt16LE(1);
        } else if (appId === 'XMP DataXMP') {
          hasXmp = true;
        }
      } else {
        // Graphic Control (0xF9), Plain Text (0x01), or other extension
        offset = skipSubBlocks(buffer, offset);
      }
      continue;
    }

    // Image Descriptor
    if (introducer === 0x2c) {
      if (offset + 9 > buffer.length) break;
      const imgPacked = buffer[offset + 8];
      const hasLocalColorTable = Boolean((imgPacked >> 7) & 0x01);
      const localColorTableSize = hasLocalColorTable
        ? 1 << ((imgPacked & 0x07) + 1)
        : 0;
      offset += 9;
      if (hasLocalColorTable) {
        offset += localColorTableSize * 3;
      }
      if (offset >= buffer.length) break;
      // Skip LZW minimum code size byte
      offset += 1;
      offset = skipSubBlocks(buffer, offset);
      frameCount += 1;
      continue;
    }

    // Unknown sentinel — stop cleanly to avoid infinite loop
    break;
  }

  return {
    version: sig,
    width,
    height,
    hasGlobalColorTable,
    colorResolution,
    sortFlag,
    colorTableSize,
    backgroundColorIndex,
    pixelAspectRatio,
    hasComment: comments.length > 0,
    comments,
    commentText: comments.length > 0 ? comments.join(' | ') : null,
    loopCount,
    frameCount,
    hasXmp,
  };
}
