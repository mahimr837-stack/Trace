import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildImageOsintAnalysisPrompt,
  extractImageMetadataFromBuffer,
  fetchImageOsintMetadata,
} from './imageMeta';

/**
 * Builds a minimal valid JPEG containing an APP1 EXIF segment with:
 * - Make: "Sony"
 * - Model: "ILCE-7M4"
 * - Software: "Lightroom 13.0"
 * - DateTimeOriginal: "2026:11:15 14:22:09"
 * - GPS: 37.774900° N, 122.419400° W (San Francisco)
 */
function buildSampleExifJpegBuffer(): Buffer {
  // Build TIFF (little-endian "II", 42, IFD0 at offset 8)
  const parts: Buffer[] = [];
  const header = Buffer.from([0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00]);
  parts.push(header);

  const makeStr = Buffer.from('Sony\0', 'ascii');
  const modelStr = Buffer.from('ILCE-7M4\0', 'ascii');
  const softStr = Buffer.from('Lightroom 13.0\0', 'ascii');
  const dateStr = Buffer.from('2026:11:15 14:22:09\0', 'ascii');

  // IFD0 has 5 entries: Make (0x010F), Model (0x0110), Software (0x0131), ExifIFD (0x8769), GPSIFD (0x8825)
  const ifd0Offset = 8;
  const ifd0Size = 2 + 5 * 12 + 4; // 66 bytes -> ends at 74
  const exifIfdOffset = ifd0Offset + ifd0Size; // 74
  // ExifIFD has 1 entry: DateTimeOriginal (0x9003)
  const exifIfdSize = 2 + 1 * 12 + 4; // 18 bytes -> ends at 92
  const gpsIfdOffset = exifIfdOffset + exifIfdSize; // 92
  // GPSIFD has 4 entries: LatRef (1), Lat (2), LngRef (3), Lng (4)
  const gpsIfdSize = 2 + 4 * 12 + 4; // 54 bytes -> ends at 146

  let dataCursor = gpsIfdOffset + gpsIfdSize; // 146
  const makeOffset = dataCursor;
  dataCursor += makeStr.length;
  const modelOffset = dataCursor;
  dataCursor += modelStr.length;
  const softOffset = dataCursor;
  dataCursor += softStr.length;
  const dateOffset = dataCursor;
  dataCursor += dateStr.length;
  const latOffset = dataCursor;
  dataCursor += 24; // 3 rationals * 8 bytes
  const lngOffset = dataCursor;
  dataCursor += 24;

  const entry = (tag: number, type: number, count: number, valueOrOffset: number) => {
    const b = Buffer.alloc(12);
    b.writeUInt16LE(tag, 0);
    b.writeUInt16LE(type, 2);
    b.writeUInt32LE(count, 4);
    b.writeUInt32LE(valueOrOffset, 8);
    return b;
  };

  const entryAsciiInline = (tag: number, text: string) => {
    const b = Buffer.alloc(12);
    b.writeUInt16LE(tag, 0);
    b.writeUInt16LE(2, 2); // ASCII
    b.writeUInt32LE(text.length + 1, 4);
    b.write(text + '\0', 8, 'ascii');
    return b;
  };

  // IFD0
  const ifd0Count = Buffer.alloc(2);
  ifd0Count.writeUInt16LE(5, 0);
  parts.push(
    ifd0Count,
    entry(0x010f, 2, makeStr.length, makeOffset),
    entry(0x0110, 2, modelStr.length, modelOffset),
    entry(0x0131, 2, softStr.length, softOffset),
    entry(0x8769, 4, 1, exifIfdOffset),
    entry(0x8825, 4, 1, gpsIfdOffset),
    Buffer.alloc(4), // next IFD = 0
  );

  // ExifIFD
  const exifCount = Buffer.alloc(2);
  exifCount.writeUInt16LE(1, 0);
  parts.push(
    exifCount,
    entry(0x9003, 2, dateStr.length, dateOffset),
    Buffer.alloc(4),
  );

  // GPSIFD
  const gpsCount = Buffer.alloc(2);
  gpsCount.writeUInt16LE(4, 0);
  parts.push(
    gpsCount,
    entryAsciiInline(0x0001, 'N'),
    entry(0x0002, 5, 3, latOffset),
    entryAsciiInline(0x0003, 'W'),
    entry(0x0004, 5, 3, lngOffset),
    Buffer.alloc(4),
  );

  // Data payloads
  const makeDmsRationals = (deg: number, min: number, secTimes100: number) => {
    const b = Buffer.alloc(24);
    b.writeUInt32LE(deg, 0);
    b.writeUInt32LE(1, 4);
    b.writeUInt32LE(min, 8);
    b.writeUInt32LE(1, 12);
    b.writeUInt32LE(secTimes100, 16);
    b.writeUInt32LE(100, 20);
    return b;
  };

  // 37.7749 = 37° 46' 29.64" ; 122.4194 = 122° 25' 9.84"
  parts.push(
    makeStr,
    modelStr,
    softStr,
    dateStr,
    makeDmsRationals(37, 46, 2964),
    makeDmsRationals(122, 25, 984),
  );

  const tiff = Buffer.concat(parts);
  const exifHeader = Buffer.from('Exif\0\0', 'ascii');
  const app1Payload = Buffer.concat([exifHeader, tiff]);
  const app1Len = Buffer.alloc(2);
  app1Len.writeUInt16BE(app1Payload.length + 2, 0);

  return Buffer.concat([
    Buffer.from([0xff, 0xd8]), // SOI
    Buffer.from([0xff, 0xe1]), // APP1
    app1Len,
    app1Payload,
    Buffer.from([0xff, 0xd9]), // EOI
  ]);
}

test('extractImageMetadataFromBuffer extracts GPS, timestamp, device make/model, and software from EXIF JPEG', () => {
  const jpegBuf = buildSampleExifJpegBuffer();
  const meta = extractImageMetadataFromBuffer(jpegBuf);

  assert.equal(meta.deviceMake, 'Sony');
  assert.equal(meta.deviceModel, 'ILCE-7M4');
  assert.equal(meta.deviceLabel, 'Sony ILCE-7M4');
  assert.equal(meta.software, 'Lightroom 13.0');
  assert.equal(meta.timestamp, '2026:11:15 14:22:09');
  assert.ok(meta.gps);
  assert.ok(Math.abs(meta.gps!.latitude - 37.7749) < 0.001);
  assert.ok(Math.abs(meta.gps!.longitude - -122.4194) < 0.001);
  assert.ok(meta.gps!.googleMapsUrl.startsWith('https://www.google.com/maps?q='));
  assert.ok(meta.tagCount >= 4);
});

test('extractImageMetadataFromBuffer handles images without EXIF gracefully', () => {
  const minimalPng = Buffer.from(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+X2dIAAAAASUVORK5CYII=',
    'base64',
  );
  const meta = extractImageMetadataFromBuffer(minimalPng);
  assert.equal(meta.gps, null);
  assert.equal(meta.deviceLabel, null);
  assert.equal(meta.dimensions, '1 × 1');
});

test('buildImageOsintAnalysisPrompt formats EXIF fields and fetchImageOsintMetadata posts to /api/osint/image-meta', async () => {
  const jpegBuf = buildSampleExifJpegBuffer();
  const meta = extractImageMetadataFromBuffer(jpegBuf);

  const prompt = buildImageOsintAnalysisPrompt({
    title: 'Suspect Vehicle',
    imageUrl: 'https://example.com/photo.jpg',
    metadata: meta,
    includesVisualImage: true,
  });
  assert.ok(prompt.includes('Sony ILCE-7M4'));
  assert.ok(prompt.includes('2026:11:15 14:22:09'));
  assert.ok(prompt.includes('Lightroom 13.0'));
  assert.ok(prompt.includes('37.7749'));

  let capturedUrl = '';
  let capturedBody: Record<string, unknown> | null = null;
  const fetched = await fetchImageOsintMetadata({
    imageBase64: `data:image/jpeg;base64,${jpegBuf.toString('base64')}`,
    fetchImpl: (async (url: string | URL | Request, init?: RequestInit) => {
      capturedUrl = String(url);
      capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<
        string,
        unknown
      >;
      return new Response(JSON.stringify(meta), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch,
  });

  assert.equal(capturedUrl, '/api/osint/image-meta');
  assert.ok(typeof capturedBody?.imageBase64 === 'string');
  assert.equal(fetched.deviceLabel, 'Sony ILCE-7M4');
});

/**
 * Builds a JPEG buffer containing an APP1 XMP segment (Creator, CreatorTool,
 * Adobe Photoshop editing History, Headline, Copyright) and an APP13 IPTC segment.
 */
function buildSampleXmpAndIptcJpegBuffer(): Buffer {
  const xmpXml = `<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
  <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
    <rdf:Description rdf:about=""
      xmlns:dc="http://purl.org/dc/elements/1.1/"
      xmlns:xmp="http://ns.adobe.com/xap/1.0/"
      xmlns:xmpMM="http://ns.adobe.com/xap/1.0/mm/"
      xmlns:stEvt="http://ns.adobe.com/xap/1.0/sType/ResourceEvent#"
      xmlns:photoshop="http://ns.adobe.com/photoshop/1.0/"
      xmp:CreatorTool="Adobe Photoshop 25.0 (Macintosh)"
      photoshop:Headline="Harbor Surveillance Frame">
      <dc:creator>
        <rdf:Seq><rdf:li>Jane Forensic</rdf:li></rdf:Seq>
      </dc:creator>
      <dc:rights>
        <rdf:Alt><rdf:li xml:lang="x-default">Copyright 2026 Trace Labs</rdf:li></rdf:Alt>
      </dc:rights>
      <xmpMM:History>
        <rdf:Seq>
          <rdf:li stEvt:action="saved" stEvt:softwareAgent="Adobe Photoshop 25.0" stEvt:when="2026-11-16T10:00:00Z"/>
        </rdf:Seq>
      </xmpMM:History>
    </rdf:Description>
  </rdf:RDF>
</x:xmpmeta>
<?xpacket end="w"?>`;

  const xmpHeader = Buffer.from('http://ns.adobe.com/xap/1.0/\0', 'ascii');
  const xmpPayload = Buffer.concat([xmpHeader, Buffer.from(xmpXml, 'utf8')]);
  const app1Len = Buffer.alloc(2);
  app1Len.writeUInt16BE(xmpPayload.length + 2, 0);

  // Build IPTC IIM records inside Photoshop 3.0 8BIM resource 0x0404 (APP13)
  const makeIptcDataset = (datasetNum: number, text: string) => {
    const val = Buffer.from(text, 'utf8');
    const hdr = Buffer.alloc(5);
    hdr[0] = 0x1c; // tag marker
    hdr[1] = 0x02; // record 2 (Application)
    hdr[2] = datasetNum;
    hdr.writeUInt16BE(val.length, 3);
    return Buffer.concat([hdr, val]);
  };

  const iptcBody = Buffer.concat([
    makeIptcDataset(105, 'Port Container Yard'), // Headline (2:105)
    makeIptcDataset(116, '© 2026 OSINT Bureau'), // Copyright Notice (2:116)
    makeIptcDataset(80, 'M. Analyst'), // By-line (2:80)
    makeIptcDataset(90, 'Rotterdam'), // City (2:90)
    makeIptcDataset(101, 'Netherlands'), // Country/Primary Location Name (2:101)
  ]);
  const paddedIptc =
    iptcBody.length % 2 === 1
      ? Buffer.concat([iptcBody, Buffer.from([0x00])])
      : iptcBody;

  const psHeader = Buffer.from('Photoshop 3.0\0', 'ascii');
  const bimHeader = Buffer.alloc(12);
  bimHeader.write('8BIM', 0, 'ascii');
  bimHeader.writeUInt16BE(0x0404, 4); // IPTC-NAA resource ID
  bimHeader.writeUInt16BE(0x0000, 6); // empty Pascal string (2 bytes)
  bimHeader.writeUInt32BE(iptcBody.length, 8);
  const app13Payload = Buffer.concat([psHeader, bimHeader, paddedIptc]);
  const app13Len = Buffer.alloc(2);
  app13Len.writeUInt16BE(app13Payload.length + 2, 0);

  return Buffer.concat([
    Buffer.from([0xff, 0xd8]), // SOI
    Buffer.from([0xff, 0xe1]), // APP1 (XMP)
    app1Len,
    xmpPayload,
    Buffer.from([0xff, 0xed]), // APP13 (IPTC)
    app13Len,
    app13Payload,
    Buffer.from([0xff, 0xd9]), // EOI
  ]);
}

test('extractImageMetadataFromBuffer extracts categorized XMP, IPTC, EXIF, ICC, and Thumbnail metadata', () => {
  const buf = buildSampleXmpAndIptcJpegBuffer();
  const meta = extractImageMetadataFromBuffer(buf);

  // XMP category & highlights
  assert.ok(Object.keys(meta.categories.XMP).length > 0);
  assert.equal(meta.xmp.creator, 'Jane Forensic');
  assert.equal(meta.xmp.creatorTool, 'Adobe Photoshop 25.0 (Macintosh)');
  assert.ok(meta.xmp.history?.includes('Adobe Photoshop 25.0'));
  assert.equal(meta.software, 'Adobe Photoshop 25.0 (Macintosh)');

  // IPTC category & highlights
  assert.ok(Object.keys(meta.categories.IPTC).length > 0);
  assert.equal(meta.iptc.headline, 'Port Container Yard');
  assert.equal(meta.iptc.copyright, '© 2026 OSINT Bureau');
  assert.equal(meta.iptc.creator, 'M. Analyst');
  assert.equal(meta.iptc.location, 'Rotterdam, Netherlands');

  // Empty categories stay cleanly empty
  assert.deepEqual(meta.categories.EXIF, {});
  assert.deepEqual(meta.categories.ICC, {});
  assert.deepEqual(meta.categories.Thumbnail, {});

  // Corrupted/non-image buffer returns empty categories without throwing
  const emptyMeta = extractImageMetadataFromBuffer(Buffer.from('not-an-image'));
  assert.deepEqual(emptyMeta.categories, {
    EXIF: {},
    XMP: {},
    IPTC: {},
    ICC: {},
    Thumbnail: {},
  });
  assert.equal(emptyMeta.xmp.creator, null);
  assert.equal(emptyMeta.iptc.headline, null);
});
