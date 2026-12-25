import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import {
  computeImageHashes,
  detectImageFormat,
  detectSocialSignatures,
  extractDeepImageMetadata,
  parseBmpStructure,
  parseGifStructure,
  parseJpegStructure,
  parsePngStructure,
  parseWebpStructure,
} from './imageMetaDeep';

// ---------------------------------------------------------------------------
// Synthetic Container Helpers
// ---------------------------------------------------------------------------

function makeJpegSegment(markerByte: number, payload: Buffer): Buffer {
  const len = Buffer.alloc(2);
  len.writeUInt16BE(payload.length + 2, 0);
  return Buffer.concat([Buffer.from([0xff, markerByte]), len, payload]);
}

function buildSyntheticJpeg(opts?: {
  sofMarker?: number;
  hY?: number;
  vY?: number;
  width?: number;
  height?: number;
  comment?: string;
  restartInterval?: number;
}): Buffer {
  const sofMarker = opts?.sofMarker ?? 0xc0;
  const hY = opts?.hY ?? 2;
  const vY = opts?.vY ?? 2;
  const width = opts?.width ?? 640;
  const height = opts?.height ?? 480;

  const jfifPayload = Buffer.alloc(14);
  jfifPayload.write('JFIF\0', 0, 'ascii');
  jfifPayload[5] = 1;
  jfifPayload[6] = 1; // 1.01
  jfifPayload[7] = 1; // dpi
  jfifPayload.writeUInt16BE(72, 8);
  jfifPayload.writeUInt16BE(72, 10);

  const dqtPayload = Buffer.alloc(65, 0x10);
  dqtPayload[0] = 0x00;

  const dhtPayload = Buffer.from([0x00, 0x00, 0x01, 0x00]);

  const sofPayload = Buffer.alloc(6 + 3 * 3);
  sofPayload[0] = 8; // precision
  sofPayload.writeUInt16BE(height, 1);
  sofPayload.writeUInt16BE(width, 3);
  sofPayload[5] = 3; // components
  sofPayload[6] = 1;
  sofPayload[7] = (hY << 4) | vY;
  sofPayload[8] = 0;
  sofPayload[9] = 2;
  sofPayload[10] = 0x11;
  sofPayload[11] = 1;
  sofPayload[12] = 3;
  sofPayload[13] = 0x11;
  sofPayload[14] = 1;

  const parts: Buffer[] = [
    Buffer.from([0xff, 0xd8]), // SOI
    makeJpegSegment(0xe0, jfifPayload),
    makeJpegSegment(0xdb, dqtPayload),
    makeJpegSegment(0xc4, dhtPayload),
  ];

  if (opts?.restartInterval !== undefined) {
    const dri = Buffer.alloc(2);
    dri.writeUInt16BE(opts.restartInterval, 0);
    parts.push(makeJpegSegment(0xdd, dri));
  }

  parts.push(makeJpegSegment(sofMarker, sofPayload));

  if (opts?.comment) {
    parts.push(makeJpegSegment(0xfe, Buffer.from(opts.comment, 'utf8')));
  }

  parts.push(
    makeJpegSegment(
      0xda,
      Buffer.from([0x03, 0x01, 0x00, 0x02, 0x11, 0x03, 0x11, 0x00, 0x3f, 0x00]),
    ),
    Buffer.from([0x00, 0x11, 0x22, 0x33]),
    Buffer.from([0xff, 0xd9]), // EOI
  );

  return Buffer.concat(parts);
}

function buildIptcDataset(datasetNum: number, text: string): Buffer {
  const val = Buffer.from(text, 'utf8');
  const hdr = Buffer.alloc(5);
  hdr[0] = 0x1c;
  hdr[1] = 0x02;
  hdr[2] = datasetNum;
  hdr.writeUInt16BE(val.length, 3);
  return Buffer.concat([hdr, val]);
}

function buildSyntheticFbmdJpeg(): { buffer: Buffer; rawIptcBlock: Buffer } {
  const rawIptcBlock = Buffer.concat([
    buildIptcDataset(40, 'FBMD01000ac0030000'),
  ]);
  const paddedIptc =
    rawIptcBlock.length % 2 === 1
      ? Buffer.concat([rawIptcBlock, Buffer.from([0x00])])
      : rawIptcBlock;

  const psHeader = Buffer.from('Photoshop 3.0\0', 'ascii');
  const bimHeader = Buffer.alloc(12);
  bimHeader.write('8BIM', 0, 'ascii');
  bimHeader.writeUInt16BE(0x0404, 4);
  bimHeader.writeUInt16BE(0x0000, 6);
  bimHeader.writeUInt32BE(rawIptcBlock.length, 8);
  const app13Payload = Buffer.concat([psHeader, bimHeader, paddedIptc]);

  const jfifPayload = Buffer.alloc(14);
  jfifPayload.write('JFIF\0', 0, 'ascii');
  jfifPayload[5] = 1;
  jfifPayload[6] = 1;
  jfifPayload[7] = 1;
  jfifPayload.writeUInt16BE(72, 8);
  jfifPayload.writeUInt16BE(72, 10);

  const buffer = Buffer.concat([
    Buffer.from([0xff, 0xd8]),
    makeJpegSegment(0xe0, jfifPayload),
    makeJpegSegment(0xed, app13Payload),
    Buffer.from([0xff, 0xd9]),
  ]);

  return { buffer, rawIptcBlock };
}

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j += 1) {
      crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function makePngChunk(type: string, data: Buffer): Buffer {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

function buildSyntheticPng(): Buffer {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

  // IHDR: 128x96, 8-bit, RGBA (colorType 6), noninterlaced
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(128, 0);
  ihdr.writeUInt32BE(96, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  // tEXt: Author\0TraceAnalyst
  const textChunk = Buffer.from('Author\0TraceAnalyst', 'latin1');

  // zTXt: Description\0\0<deflated>
  const ztxtChunk = Buffer.concat([
    Buffer.from('Description\0\0', 'latin1'),
    deflateSync(Buffer.from('Compressed note', 'utf8')),
  ]);

  // pHYs: 2835 x 2835 pixels per meter (~72 dpi)
  const phys = Buffer.alloc(9);
  phys.writeUInt32BE(2835, 0);
  phys.writeUInt32BE(2835, 4);
  phys[8] = 1;

  // tIME: 2026-12-25 10:30:45
  const time = Buffer.alloc(7);
  time.writeUInt16BE(2026, 0);
  time[2] = 12;
  time[3] = 25;
  time[4] = 10;
  time[5] = 30;
  time[6] = 45;

  // gAMA: 45455 (0.45455)
  const gama = Buffer.alloc(4);
  gama.writeUInt32BE(45455, 0);

  // Dummy IDAT
  const idat = Buffer.from([0x78, 0x9c, 0x63, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01]);

  return Buffer.concat([
    sig,
    makePngChunk('IHDR', ihdr),
    makePngChunk('tEXt', textChunk),
    makePngChunk('zTXt', ztxtChunk),
    makePngChunk('pHYs', phys),
    makePngChunk('tIME', time),
    makePngChunk('gAMA', gama),
    makePngChunk('IDAT', idat),
    makePngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function makeWebpChunk(fourCc: string, payload: Buffer): Buffer {
  const size = Buffer.alloc(4);
  size.writeUInt32LE(payload.length, 0);
  const pad = payload.length % 2 === 1 ? Buffer.from([0x00]) : Buffer.alloc(0);
  return Buffer.concat([Buffer.from(fourCc, 'ascii'), size, payload, pad]);
}

function buildSyntheticWebp(): Buffer {
  // VP8X flags: ICC (bit 5) | Alpha (bit 4) | EXIF (bit 3) | XMP (bit 2) | Animation (bit 1) = 0x3E
  const vp8xPayload = Buffer.alloc(10);
  vp8xPayload[0] = 0x3e;
  // canvasWidth = 320 -> stored 319 (0x013F)
  const wMinus1 = 319;
  vp8xPayload[4] = wMinus1 & 0xff;
  vp8xPayload[5] = (wMinus1 >> 8) & 0xff;
  vp8xPayload[6] = (wMinus1 >> 16) & 0xff;
  // canvasHeight = 240 -> stored 239 (0x00EF)
  const hMinus1 = 239;
  vp8xPayload[7] = hMinus1 & 0xff;
  vp8xPayload[8] = (hMinus1 >> 8) & 0xff;
  vp8xPayload[9] = (hMinus1 >> 16) & 0xff;

  const chunks = Buffer.concat([
    makeWebpChunk('VP8X', vp8xPayload),
    makeWebpChunk('ANMF', Buffer.alloc(16, 0x00)),
    makeWebpChunk('ANMF', Buffer.alloc(16, 0x00)),
    makeWebpChunk('EXIF', Buffer.from('EXIF!', 'ascii')), // odd length tests padding
  ]);

  const riffHeader = Buffer.alloc(12);
  riffHeader.write('RIFF', 0, 'ascii');
  riffHeader.writeUInt32LE(4 + chunks.length, 4);
  riffHeader.write('WEBP', 8, 'ascii');
  return Buffer.concat([riffHeader, chunks]);
}

function buildSyntheticGif(): Buffer {
  const header = Buffer.from('GIF89a', 'ascii');
  const lsd = Buffer.alloc(7);
  lsd.writeUInt16LE(100, 0); // width
  lsd.writeUInt16LE(80, 2); // height
  // GCT flag=1, colorRes=7 (8-bit), sort=0, size=1 (4 colors -> 12 bytes)
  lsd[4] = 0b11110001;
  lsd[5] = 0; // bg color index
  lsd[6] = 0; // aspect ratio
  const gct = Buffer.alloc(4 * 3, 0xaa);

  // NETSCAPE2.0 looping extension (loop count = 0 = infinite)
  const netscapeExt = Buffer.concat([
    Buffer.from([0x21, 0xff, 0x0b]),
    Buffer.from('NETSCAPE2.0', 'ascii'),
    Buffer.from([0x03, 0x01, 0x00, 0x00, 0x00]),
  ]);

  // Comment extension
  const commentStr = Buffer.from('OSINT GIF Comment', 'utf8');
  const commentExt = Buffer.concat([
    Buffer.from([0x21, 0xfe, commentStr.length]),
    commentStr,
    Buffer.from([0x00]),
  ]);

  // Image descriptor + minimal LZW block
  const imgDesc = Buffer.alloc(10);
  imgDesc[0] = 0x2c;
  imgDesc.writeUInt16LE(100, 5);
  imgDesc.writeUInt16LE(80, 7);
  imgDesc[9] = 0x00; // no local color table
  const imgData = Buffer.from([0x02, 0x02, 0x4c, 0x01, 0x00]);

  const trailer = Buffer.from([0x3b]);

  return Buffer.concat([
    header,
    lsd,
    gct,
    netscapeExt,
    commentExt,
    imgDesc,
    imgData,
    trailer,
  ]);
}

function buildSyntheticBmp(): Buffer {
  const fileHeader = Buffer.alloc(14);
  fileHeader.write('BM', 0, 'ascii');
  fileHeader.writeUInt32LE(54 + 16, 2); // file size
  fileHeader.writeUInt32LE(54, 10); // pixel data offset

  const dib = Buffer.alloc(40);
  dib.writeUInt32LE(40, 0); // BITMAPINFOHEADER
  dib.writeInt32LE(256, 4); // width
  dib.writeInt32LE(128, 8); // height
  dib.writeUInt16LE(1, 12); // planes
  dib.writeUInt16LE(24, 14); // bitDepth
  dib.writeUInt32LE(0, 16); // compression = None
  dib.writeUInt32LE(256 * 128 * 3, 20); // imageSize
  dib.writeInt32LE(2835, 24); // xPixelsPerMeter
  dib.writeInt32LE(2835, 28); // yPixelsPerMeter

  return Buffer.concat([fileHeader, dib, Buffer.alloc(16, 0x00)]);
}

function buildSyntheticFtyp(majorBrand: string, compatBrand: string): Buffer {
  const buf = Buffer.alloc(20);
  buf.writeUInt32BE(20, 0);
  buf.write('ftyp', 4, 'ascii');
  buf.write(majorBrand.padEnd(4, ' '), 8, 'ascii');
  buf.writeUInt32BE(0, 12);
  buf.write(compatBrand.padEnd(4, ' '), 16, 'ascii');
  return buf;
}

function findField(
  fields: Array<{ field: string; value: string }>,
  name: string,
): string | undefined {
  return fields.find((f) => f.field === name)?.value;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('detectImageFormat', () => {
  it('detects JPEG, PNG, WebP, GIF, BMP, TIFF (LE & BE), HEIC, AVIF, and unknown', () => {
    assert.equal(detectImageFormat(buildSyntheticJpeg()), 'jpeg');
    assert.equal(detectImageFormat(buildSyntheticPng()), 'png');
    assert.equal(detectImageFormat(buildSyntheticWebp()), 'webp');
    assert.equal(detectImageFormat(buildSyntheticGif()), 'gif');
    assert.equal(detectImageFormat(buildSyntheticBmp()), 'bmp');
    assert.equal(
      detectImageFormat(Buffer.from([0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00])),
      'tiff',
    );
    assert.equal(
      detectImageFormat(Buffer.from([0x4d, 0x4d, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x08])),
      'tiff',
    );
    assert.equal(detectImageFormat(buildSyntheticFtyp('heic', 'mif1')), 'heic');
    assert.equal(detectImageFormat(buildSyntheticFtyp('avif', 'mif1')), 'avif');
    assert.equal(detectImageFormat(buildSyntheticFtyp('mif1', 'avif')), 'avif');
    assert.equal(detectImageFormat(Buffer.from('not-an-image')), 'unknown');
  });
});

describe('imageMetaDeep — hashes and RawHeaderHex wrap', () => {
  it('computes exact md5, sha1, and sha256 hex digests and includes SHA1/SHA256 fields', () => {
    const buf = Buffer.from('hello world', 'utf8');
    const hashes = computeImageHashes(buf);

    assert.equal(hashes.md5, '5eb63bbbe01eeed093cb22bb8f5acdc3');
    assert.equal(hashes.sha1, '2aae6c35c94fcfb415dbe95f408b9ce91ee846ed');
    assert.equal(
      hashes.sha256,
      'b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9',
    );

    const deep = extractDeepImageMetadata(buf, 'hello.bin');
    assert.equal(findField(deep.fields, 'SHA1'), hashes.sha1);
    assert.equal(findField(deep.fields, 'SHA256'), hashes.sha256);

    const bigJpeg = buildSyntheticJpeg();
    const bigDeep = extractDeepImageMetadata(bigJpeg, 'test.jpg');
    const lines = bigDeep.rawHeaderHex.split('\n');
    assert.ok(lines[0].split(' ').length === 32);
    assert.ok(bigDeep.rawHeaderHex.startsWith('FF D8 FF E0'));
  });
});

describe('jpegStructure — markers, subsampling, and encoding process', () => {
  it('parses JFIF, DQT, DHT, DRI, COM, SOF0 (4:2:0) and stops at SOS', () => {
    const jpeg = buildSyntheticJpeg({
      hY: 2,
      vY: 2,
      comment: 'Traceboard test comment',
      restartInterval: 16,
    });
    const parsed = parseJpegStructure(jpeg);
    assert.ok(parsed);
    const { structure } = parsed;
    assert.equal(structure.reachedSos, true);
    assert.equal(structure.dqtCount, 1);
    assert.equal(structure.dhtCount, 1);
    assert.equal(structure.restartInterval, 16);
    assert.deepEqual(structure.comments, ['Traceboard test comment']);
    assert.equal(structure.jfif?.version, '1.01');
    assert.equal(structure.sof?.yCbCrSubSampling, '4:2:0 (2 2)');
    assert.equal(structure.sof?.encodingProcess, 'Baseline DCT, Huffman coding');
  });

  it('derives 4:2:2, 4:4:4 subsampling and SOF2 Progressive DCT', () => {
    const j422 = parseJpegStructure(buildSyntheticJpeg({ hY: 2, vY: 1, sofMarker: 0xc2 }));
    assert.equal(j422?.structure.sof?.yCbCrSubSampling, '4:2:2');
    assert.equal(j422?.structure.sof?.encodingProcess, 'Progressive DCT, Huffman coding');

    const j444 = parseJpegStructure(buildSyntheticJpeg({ hY: 1, vY: 1, sofMarker: 0xc3 }));
    assert.equal(j444?.structure.sof?.yCbCrSubSampling, '4:4:4');
    assert.equal(j444?.structure.sof?.encodingProcess, 'Lossless');
  });
});

describe('pngStructure — tEXt, zTXt, pHYs, tIME', () => {
  it('parses PNG IHDR, tEXt, zTXt, pHYs, tIME, gAMA, IDAT, and IEND', () => {
    const png = buildSyntheticPng();
    const parsed = parsePngStructure(png);
    assert.ok(parsed);
    const s = parsed.structure;
    assert.equal(s.width, 128);
    assert.equal(s.height, 96);
    assert.equal(s.bitDepth, 8);
    assert.equal(s.colorType, 'RGBA');
    assert.equal(s.interlaceMethod, 'Noninterlaced');
    assert.deepEqual(s.textChunks, [
      { keyword: 'Author', value: 'TraceAnalyst' },
      { keyword: 'Description', value: 'Compressed note' },
    ]);
    assert.deepEqual(s.phys, {
      pixelsPerUnitX: 2835,
      pixelsPerUnitY: 2835,
      unitCode: 1,
      unit: 'meter',
    });
    assert.equal(s.time?.formatted, '2026-12-25 10:30:45');
    assert.equal(s.gamma, 0.45455);
    assert.equal(s.idatChunkCount, 1);
    assert.equal(s.reachedIend, true);

    const deep = extractDeepImageMetadata(png, 'sample.png');
    assert.equal(deep.format, 'png');
    assert.equal(findField(deep.fields, 'BitDepth'), '8');
    assert.equal(findField(deep.fields, 'ColorType'), 'RGBA');
    assert.equal(findField(deep.fields, 'Interlace'), 'Noninterlaced');
    assert.equal(findField(deep.fields, 'pHYs'), '2835x2835 (meter)');
    assert.equal(findField(deep.fields, 'tIME'), '2026-12-25 10:30:45');
    assert.ok(findField(deep.fields, 'TextChunks')?.includes('Author=TraceAnalyst'));
  });

  it('caps zTXt inflateSync output at 256 KB and skips oversized decompression bombs safely', () => {
    const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(1, 0);
    ihdr.writeUInt32BE(1, 4);
    ihdr[8] = 8;
    ihdr[9] = 2;

    // 512 KB of repeated bytes compresses to ~1 KB, exceeding the 256 KB inflate cap
    const bombCompressed = deflateSync(Buffer.alloc(512 * 1024, 0x41));
    const bombZtxt = Buffer.concat([
      Buffer.from('Bomb', 'ascii'),
      Buffer.from([0x00, 0x00]),
      bombCompressed,
    ]);

    const pngBomb = Buffer.concat([
      sig,
      makePngChunk('IHDR', ihdr),
      makePngChunk('zTXt', bombZtxt),
      makePngChunk('IEND', Buffer.alloc(0)),
    ]);

    const parsed = parsePngStructure(pngBomb);
    assert.ok(parsed);
    assert.equal(parsed.structure.textChunks.length, 0);
  });
});

describe('webpStructure — VP8X flags & chunks', () => {
  it('parses VP8X flag bits, 24-bit canvas dimensions, animation frames, and odd-sized EXIF chunk', () => {
    const webp = buildSyntheticWebp();
    const s = parseWebpStructure(webp);
    assert.ok(s);
    assert.ok(s.vp8x);
    assert.equal(s.vp8x.icc, true);
    assert.equal(s.vp8x.alpha, true);
    assert.equal(s.vp8x.exif, true);
    assert.equal(s.vp8x.xmp, true);
    assert.equal(s.vp8x.animation, true);
    assert.equal(s.vp8x.canvasWidth, 320);
    assert.equal(s.vp8x.canvasHeight, 240);
    assert.equal(s.animationFrameCount, 2);
    assert.equal(s.hasExif, true);
    assert.equal(s.exifSize, 5);
    assert.deepEqual(s.chunks, ['VP8X', 'ANMF', 'ANMF', 'EXIF']);

    const deep = extractDeepImageMetadata(webp, 'anim.webp');
    assert.equal(deep.format, 'webp');
    assert.equal(findField(deep.fields, 'CanvasSize'), '320x240');
    assert.equal(findField(deep.fields, 'ChunkLayout'), 'VP8X -> ANMF -> ANMF -> EXIF');
    assert.equal(findField(deep.fields, 'AnimationFrames'), '2');
  });
});

describe('gifStructure — header, LSD, loop, comment extension', () => {
  it('parses GIF89a dimensions, global color table, loop count, frame count, and comment', () => {
    const gif = buildSyntheticGif();
    const s = parseGifStructure(gif);
    assert.ok(s);
    assert.equal(s.version, 'GIF89a');
    assert.equal(s.width, 100);
    assert.equal(s.height, 80);
    assert.equal(s.hasGlobalColorTable, true);
    assert.equal(s.colorTableSize, 4);
    assert.equal(s.loopCount, 0);
    assert.equal(s.frameCount, 1);
    assert.equal(s.hasComment, true);
    assert.equal(s.commentText, 'OSINT GIF Comment');

    const deep = extractDeepImageMetadata(gif, 'sample.gif');
    assert.equal(deep.format, 'gif');
    assert.equal(findField(deep.fields, 'Version'), 'GIF89a');
    assert.equal(findField(deep.fields, 'Comment'), 'OSINT GIF Comment');
    assert.equal(findField(deep.fields, 'Frames'), '1');
  });
});

describe('bmpStructure — BITMAPINFOHEADER', () => {
  it('parses BMP header, dimensions, bit depth, compression, and resolution', () => {
    const bmp = buildSyntheticBmp();
    const s = parseBmpStructure(bmp);
    assert.ok(s);
    assert.equal(s.dibVersion, 'BITMAPINFOHEADER');
    assert.equal(s.width, 256);
    assert.equal(s.height, 128);
    assert.equal(s.planes, 1);
    assert.equal(s.bitDepth, 24);
    assert.equal(s.compression, 'None');
    assert.equal(s.xPixelsPerMeter, 2835);
    assert.equal(s.yPixelsPerMeter, 2835);

    const deep = extractDeepImageMetadata(bmp, 'sample.bmp');
    assert.equal(deep.format, 'bmp');
    assert.equal(findField(deep.fields, 'BitDepth'), '24');
    assert.equal(findField(deep.fields, 'Compression'), 'None');
  });
});

describe('social signature detection (Meta FBMD, WhatsApp, Instagram)', () => {
  it('reports Meta property (Facebook/Instagram/WhatsApp) for FBMD without specific Software tag', () => {
    const res = detectSocialSignatures({
      format: 'jpeg',
      iptcTags: [
        { tag: 'SpecialInstructions', value: 'FBMD01000ac0030000' },
      ],
      exifTags: [],
      hasExifContainerFlag: false,
      hasIptcBlock: true,
    });
    assert.equal(res.socialOrigin, 'Meta property (Facebook/Instagram/WhatsApp)');
    assert.equal(res.exifStripped, true);
    assert.ok(res.socialSignatures.some((s) => s.platform === 'meta'));
  });

  it('prefers specific WhatsApp / Instagram origin when Software tag matches', () => {
    const wa = detectSocialSignatures({
      format: 'jpeg',
      iptcTags: [],
      exifTags: [{ tag: 'Software', value: 'WhatsApp Image Encoder' }],
      hasExifContainerFlag: true,
    });
    assert.equal(wa.socialOrigin, 'WhatsApp');

    const ig = detectSocialSignatures({
      format: 'jpeg',
      iptcTags: [{ tag: 'SpecialInstructions', value: 'FBMD01000ac0030000' }],
      exifTags: [{ tag: 'Software', value: 'Instagram' }],
      hasExifContainerFlag: true,
    });
    assert.equal(ig.socialOrigin, 'Instagram');
  });

  it('extracts APP13 IPTC digest and flags Meta FBMD + exifStripped from synthetic JPEG bytes', () => {
    const { buffer, rawIptcBlock } = buildSyntheticFbmdJpeg();
    const expectedDigest = createHash('md5').update(rawIptcBlock).digest('hex');

    const deep = extractDeepImageMetadata(buffer, 'meta_photo.jpg');
    assert.equal(deep.iptcDigest, expectedDigest);
    assert.equal(findField(deep.fields, 'CurrentIPTCDigest'), expectedDigest);
    assert.equal(deep.exifStripped, true);
    assert.equal(deep.socialOrigin, 'Meta property (Facebook/Instagram/WhatsApp)');
    assert.ok(
      deep.socialSignatures.some(
        (s) =>
          s.platform === 'meta' &&
          s.evidence === 'IPTC SpecialInstructions starts with FBMD',
      ),
    );
  });
});
