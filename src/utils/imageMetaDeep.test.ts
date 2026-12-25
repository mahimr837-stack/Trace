import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  computeImageHashes,
  detectSocialSignatures,
  extractDeepImageMetadata,
  parseJpegStructure,
} from './imageMetaDeep';

function makeSegment(markerByte: number, payload: Buffer): Buffer {
  const len = Buffer.alloc(2);
  len.writeUInt16BE(payload.length + 2, 0);
  return Buffer.concat([Buffer.from([0xff, markerByte]), len, payload]);
}

function buildSyntheticMinimalJpeg(): Buffer {
  // APP0 JFIF v1.01, density units = 1 (dpi), 72x72, thumbnail 0x0
  const jfifPayload = Buffer.alloc(14);
  jfifPayload.write('JFIF\0', 0, 'ascii');
  jfifPayload[5] = 1; // major
  jfifPayload[6] = 1; // minor -> 1.01
  jfifPayload[7] = 1; // dpi
  jfifPayload.writeUInt16BE(72, 8); // XResolution
  jfifPayload.writeUInt16BE(72, 10); // YResolution
  jfifPayload[12] = 0; // thumb W
  jfifPayload[13] = 0; // thumb H

  // DQT (dummy 65-byte quantization table)
  const dqtPayload = Buffer.alloc(65, 0x10);
  dqtPayload[0] = 0x00;

  // DHT (dummy Huffman table)
  const dhtPayload = Buffer.from([0x00, 0x00, 0x01, 0x00]);

  // SOF0: 8-bit precision, 640x480, 3 components (Y: 2x2, Cb: 1x1, Cr: 1x1 -> YCbCr4:2:0)
  const sof0Payload = Buffer.alloc(6 + 3 * 3);
  sof0Payload[0] = 8; // bits per sample
  sof0Payload.writeUInt16BE(480, 1); // height
  sof0Payload.writeUInt16BE(640, 3); // width
  sof0Payload[5] = 3; // num components
  // Y
  sof0Payload[6] = 1;
  sof0Payload[7] = 0x22; // h=2, v=2
  sof0Payload[8] = 0;
  // Cb
  sof0Payload[9] = 2;
  sof0Payload[10] = 0x11; // h=1, v=1
  sof0Payload[11] = 1;
  // Cr
  sof0Payload[12] = 3;
  sof0Payload[13] = 0x11; // h=1, v=1
  sof0Payload[14] = 1;

  // COM
  const comPayload = Buffer.from('Traceboard test comment', 'utf8');

  // SOS header
  const sosPayload = Buffer.from([
    0x03, 0x01, 0x00, 0x02, 0x11, 0x03, 0x11, 0x00, 0x3f, 0x00,
  ]);

  return Buffer.concat([
    Buffer.from([0xff, 0xd8]), // SOI
    makeSegment(0xe0, jfifPayload),
    makeSegment(0xdb, dqtPayload),
    makeSegment(0xc4, dhtPayload),
    makeSegment(0xc0, sof0Payload),
    makeSegment(0xfe, comPayload),
    makeSegment(0xda, sosPayload),
    Buffer.from([0x00, 0x11, 0x22, 0x33]), // dummy scan data
    Buffer.from([0xff, 0xd9]), // EOI
  ]);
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
    buildIptcDataset(40, 'FBMD01000ac0030000'), // IPTC 2:40 Special Instructions
  ]);
  const paddedIptc =
    rawIptcBlock.length % 2 === 1
      ? Buffer.concat([rawIptcBlock, Buffer.from([0x00])])
      : rawIptcBlock;

  const psHeader = Buffer.from('Photoshop 3.0\0', 'ascii');
  const bimHeader = Buffer.alloc(12);
  bimHeader.write('8BIM', 0, 'ascii');
  bimHeader.writeUInt16BE(0x0404, 4); // IPTC-NAA resource ID
  bimHeader.writeUInt16BE(0x0000, 6); // empty Pascal string (2 bytes)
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
    Buffer.from([0xff, 0xd8]), // SOI
    makeSegment(0xe0, jfifPayload),
    makeSegment(0xed, app13Payload),
    Buffer.from([0xff, 0xd9]), // EOI
  ]);

  return { buffer, rawIptcBlock };
}

function findField(
  fields: Array<{ field: string; value: string }>,
  name: string,
): string | undefined {
  return fields.find((f) => f.field === name)?.value;
}

describe('imageMetaDeep — hashes', () => {
  it('computes exact md5, sha1, and sha256 hex digests for a known buffer', () => {
    const buf = Buffer.from('hello world', 'utf8');
    const hashes = computeImageHashes(buf);

    assert.equal(hashes.md5, '5eb63bbbe01eeed093cb22bb8f5acdc3');
    assert.equal(hashes.sha1, '2aae6c35c94fcfb415dbe95f408b9ce91ee846ed');
    assert.equal(
      hashes.sha256,
      'b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9',
    );
  });
});

describe('imageMetaDeep — JPEG marker parser', () => {
  it('parses JFIF APP0, SOF0, DQT, DHT, COM, and stops at SOS', () => {
    const jpeg = buildSyntheticMinimalJpeg();
    const parsed = parseJpegStructure(jpeg);
    assert.ok(parsed);

    const { structure } = parsed;
    assert.equal(structure.isValidJpeg, true);
    assert.equal(structure.reachedSos, true);
    assert.equal(structure.dqtCount, 1);
    assert.equal(structure.dhtCount, 1);
    assert.deepEqual(structure.comments, ['Traceboard test comment']);
    assert.equal(structure.hasExif, false);
    assert.equal(structure.hasXmp, false);
    assert.equal(structure.hasIcc, false);

    assert.ok(structure.jfif);
    assert.equal(structure.jfif.version, '1.01');
    assert.equal(structure.jfif.xResolution, 72);
    assert.equal(structure.jfif.yResolution, 72);
    assert.equal(structure.jfif.resolutionUnit, 'dpi');

    assert.ok(structure.sof);
    assert.equal(structure.sof.marker, 'SOF0');
    assert.equal(structure.sof.bitsPerSample, 8);
    assert.equal(structure.sof.width, 640);
    assert.equal(structure.sof.height, 480);
    assert.equal(structure.sof.colorComponents, 3);
    assert.ok(structure.sof.yCbCrSubSampling?.includes('4:2:0'));
    assert.ok(structure.sof.encodingProcess.includes('Baseline DCT'));

    const deep = extractDeepImageMetadata(jpeg, 'synthetic.jpg');
    assert.equal(findField(deep.fields, 'FileName'), 'synthetic.jpg');
    assert.equal(findField(deep.fields, 'FileType'), 'JPEG');
    assert.equal(findField(deep.fields, 'MIMEType'), 'image/jpeg');
    assert.equal(findField(deep.fields, 'ImageWidth'), '640');
    assert.equal(findField(deep.fields, 'ImageHeight'), '480');
    assert.equal(findField(deep.fields, 'ImageSize'), '640x480');
    assert.equal(findField(deep.fields, 'JFIFVersion'), '1.01');
    assert.equal(findField(deep.fields, 'XResolution'), '72');
    assert.equal(findField(deep.fields, 'YResolution'), '72');
    assert.equal(findField(deep.fields, 'ResolutionUnit'), 'dpi');
    assert.equal(findField(deep.fields, 'BitsPerSample'), '8');
    assert.equal(findField(deep.fields, 'ColorComponents'), '3');
    assert.ok(findField(deep.fields, 'YCbCrSubSampling')?.includes('4:2:0'));
    assert.ok(findField(deep.fields, 'EncodingProcess')?.includes('Baseline DCT'));
    assert.ok(deep.rawHeaderHex.startsWith('FF D8 FF E0'));
    assert.ok(findField(deep.fields, 'RawHeaderHex')?.startsWith('FF D8 FF E0'));
  });
});

describe('imageMetaDeep — social signature detection & IPTC digest', () => {
  it('detects FBMD directly via detectSocialSignatures helper', () => {
    const res = detectSocialSignatures({
      iptcTags: [
        { tag: 'SpecialInstructions', value: 'FBMD01000ac0030000' },
      ],
      exifTags: [],
      isValidJpeg: true,
      hasExif: false,
      hasIptcBlock: true,
    });

    assert.deepEqual(res.socialSignatures, [
      {
        platform: 'facebook',
        evidence: 'IPTC SpecialInstructions starts with FBMD',
      },
    ]);
    assert.equal(res.socialOrigin, 'Facebook (re-encoded/stripped)');
    assert.equal(res.exifStripped, true);
  });

  it('extracts raw APP13 IPTC block digest and flags FBMD + exifStripped from JPEG bytes', () => {
    const { buffer, rawIptcBlock } = buildSyntheticFbmdJpeg();
    const expectedDigest = createHash('md5').update(rawIptcBlock).digest('hex');

    const deep = extractDeepImageMetadata(buffer, 'fb_photo.jpg');
    assert.equal(deep.iptcDigest, expectedDigest);
    assert.equal(findField(deep.fields, 'CurrentIPTCDigest'), expectedDigest);
    assert.equal(deep.exifStripped, true);
    assert.equal(deep.socialOrigin, 'Facebook (re-encoded/stripped)');
    assert.ok(
      deep.socialSignatures.some(
        (s) =>
          s.platform === 'facebook' &&
          s.evidence === 'IPTC SpecialInstructions starts with FBMD',
      ),
    );
  });
});
