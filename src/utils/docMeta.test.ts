import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildDocOpsecPrompt,
  DOC_OPSEC_ANALYSIS_PROMPT,
  DocMetaError,
  formatDocDate,
  isPdfMagicHeader,
  mapPdfInfoToDocMeta,
  parsePdfDateString,
  pickDocumentUrlFromSearchResults,
  runBackendDocMeta,
  sanitizeDocMetaUrl,
} from './docMeta';
import {
  downloadAndExtractDocMeta,
  extractPdfMetadataFromBuffer,
} from './docMetaParser';
import {
  createOsintNode,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';

/**
 * Builds a minimal, spec-compliant PDF 1.4 buffer with a real /Info dictionary
 * so `pdf-parse` parses actual Author, Creator, Producer, CreationDate, and ModDate.
 */
function buildMinimalTestPdfBuffer(info: {
  author: string;
  creator: string;
  producer: string;
  creationDate: string;
  modDate: string;
  title?: string;
}): Buffer {
  const objects: string[] = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n',
    `4 0 obj\n<< /Author (${info.author}) /Creator (${info.creator}) /Producer (${info.producer}) /CreationDate (${info.creationDate}) /ModDate (${info.modDate})${info.title ? ` /Title (${info.title})` : ''} >>\nendobj\n`,
  ];

  let body = '%PDF-1.4\n';
  const offsets: number[] = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(body, 'utf8'));
    body += obj;
  }

  const xrefOffset = Buffer.byteLength(body, 'utf8');
  body += `xref\n0 ${objects.length + 1}\n`;
  body += '0000000000 65535 f \n';
  for (let i = 1; i <= objects.length; i++) {
    body += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  body += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R /Info 4 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;

  return Buffer.from(body, 'utf8');
}

describe('sanitizeDocMetaUrl & PDF helpers', () => {
  it('accepts valid public http(s) URLs and rejects private/SSRF or non-http URLs', () => {
    const ok = sanitizeDocMetaUrl('https://example.org/docs/q4-report.pdf');
    assert.equal(ok.valid, true);
    if (ok.valid) {
      assert.equal(ok.url, 'https://example.org/docs/q4-report.pdf');
    }

    assert.equal(sanitizeDocMetaUrl('').valid, false);
    assert.equal(sanitizeDocMetaUrl('file:///etc/passwd').valid, false);
    assert.equal(sanitizeDocMetaUrl('http://127.0.0.1/secret.pdf').valid, false);
    assert.equal(sanitizeDocMetaUrl('http://192.168.1.5/internal.pdf').valid, false);
    assert.equal(sanitizeDocMetaUrl('http://localhost:3000/test.pdf').valid, false);
    assert.equal(sanitizeDocMetaUrl('https://user:pass@example.com/a.pdf').valid, false);
  });

  it('parses PDF D: date strings, checks %PDF- magic header, and prefers .pdf URLs', () => {
    assert.equal(
      parsePdfDateString("D:20240315143025+02'00'"),
      '2024-03-15T12:30:25.000Z',
    );
    assert.equal(
      parsePdfDateString('D:20250101090000Z'),
      '2025-01-01T09:00:00.000Z',
    );
    assert.equal(formatDocDate('2025-01-01T09:00:00.000Z'), '2025-01-01 09:00 UTC');

    assert.equal(isPdfMagicHeader(Buffer.from('%PDF-1.7\n...')), true);
    assert.equal(isPdfMagicHeader(Buffer.from('<html>not pdf</html>')), false);

    assert.equal(
      pickDocumentUrlFromSearchResults([
        'https://example.com/index.html',
        'https://example.com/files/leak.pdf?download=1',
      ]),
      'https://example.com/files/leak.pdf?download=1',
    );
  });

  it('maps pdf-parse info dictionary into normalized DocMetaResult', () => {
    const mapped = mapPdfInfoToDocMeta({
      url: 'https://corp.example.com/memo.pdf',
      fileSizeBytes: 24576,
      pageCount: 4,
      info: {
        Author: 'j.doe_corp',
        Creator: 'Microsoft Word 2019',
        Producer: 'Acrobat Distiller 11.0 (Windows)',
        CreationDate: 'D:20240610112233Z',
        ModDate: 'D:20240611081500Z',
        Title: 'Internal Q2 Memo',
      },
    });

    assert.equal(mapped.fileName, 'memo.pdf');
    assert.equal(mapped.author, 'j.doe_corp');
    assert.equal(mapped.creator, 'Microsoft Word 2019');
    assert.equal(mapped.producer, 'Acrobat Distiller 11.0 (Windows)');
    assert.equal(mapped.creationDate, '2024-06-10T11:22:33.000Z');
    assert.equal(mapped.modDate, '2024-06-11T08:15:00.000Z');
    assert.equal(mapped.pageCount, 4);
  });
});

describe('extractPdfMetadataFromBuffer & downloadAndExtractDocMeta', () => {
  const samplePdfBuffer = buildMinimalTestPdfBuffer({
    author: 'jsmith-admin',
    creator: 'Microsoft Word 2019',
    producer: 'Adobe PDF Library 15.0',
    creationDate: 'D:20240501101500Z',
    modDate: 'D:20240502164500Z',
    title: 'Briefing',
  });

  it('parses real metadata from a PDF buffer using pdf-parse', async () => {
    const result = await extractPdfMetadataFromBuffer(samplePdfBuffer, {
      url: 'https://example.com/briefing.pdf',
    });

    assert.equal(result.fileName, 'briefing.pdf');
    assert.equal(result.pageCount, 1);
    assert.equal(result.author, 'jsmith-admin');
    assert.equal(result.creator, 'Microsoft Word 2019');
    assert.equal(result.producer, 'Adobe PDF Library 15.0');
    assert.equal(result.creationDate, '2024-05-01T10:15:00.000Z');
    assert.equal(result.modDate, '2024-05-02T16:45:00.000Z');
  });

  it('downloads and extracts metadata via fetch, enforcing size limit, PDF check, and timeout', async () => {
    const okFetch: typeof fetch = async () =>
      new Response(new Uint8Array(samplePdfBuffer), {
        status: 200,
        headers: {
          'content-type': 'application/pdf',
          'content-length': String(samplePdfBuffer.byteLength),
        },
      });

    const extracted = await downloadAndExtractDocMeta({
      url: 'https://example.com/briefing.pdf',
      fetchImpl: okFetch,
    });
    assert.equal(extracted.author, 'jsmith-admin');
    assert.equal(extracted.creator, 'Microsoft Word 2019');

    // Oversized file -> 413 FILE_TOO_LARGE
    const hugeFetch: typeof fetch = async () =>
      new Response(new Uint8Array(samplePdfBuffer), {
        status: 200,
        headers: { 'content-length': String(20 * 1024 * 1024) },
      });
    await assert.rejects(
      () =>
        downloadAndExtractDocMeta({
          url: 'https://example.com/huge.pdf',
          maxBytes: 10 * 1024 * 1024,
          fetchImpl: hugeFetch,
        }),
      (err: unknown) => {
        assert.ok(err instanceof DocMetaError);
        assert.equal(err.status, 413);
        assert.equal(err.code, 'FILE_TOO_LARGE');
        return true;
      },
    );

    // Non-PDF file -> 415 UNSUPPORTED_FILE_TYPE
    const htmlFetch: typeof fetch = async () =>
      new Response('<html><body>Not a PDF</body></html>', {
        status: 200,
        headers: { 'content-type': 'text/html' },
      });
    await assert.rejects(
      () =>
        downloadAndExtractDocMeta({
          url: 'https://example.com/not-a-pdf',
          fetchImpl: htmlFetch,
        }),
      (err: unknown) => {
        assert.ok(err instanceof DocMetaError);
        assert.equal(err.status, 415);
        assert.equal(err.code, 'UNSUPPORTED_FILE_TYPE');
        return true;
      },
    );

    // Timeout -> 504 UPSTREAM_TIMEOUT
    const abortFetch: typeof fetch = async () => {
      const err = new Error('aborted');
      err.name = 'AbortError';
      throw err;
    };
    await assert.rejects(
      () =>
        downloadAndExtractDocMeta({
          url: 'https://example.com/slow.pdf',
          timeoutMs: 50,
          fetchImpl: abortFetch,
        }),
      (err: unknown) => {
        assert.ok(err instanceof DocMetaError);
        assert.equal(err.status, 504);
        assert.equal(err.code, 'UPSTREAM_TIMEOUT');
        return true;
      },
    );
  });

  it('builds exact OPSEC prompt and POSTs { url } to /api/osint/doc-meta', async () => {
    const sampleMeta = mapPdfInfoToDocMeta({
      url: 'https://example.com/briefing.pdf',
      fileSizeBytes: 5120,
      pageCount: 2,
      info: {
        Author: 'jsmith-admin',
        Creator: 'Microsoft Word 2019',
        Producer: 'Adobe PDF Library 15.0',
        CreationDate: 'D:20240501101500Z',
        ModDate: 'D:20240502164500Z',
      },
    });

    const prompt = buildDocOpsecPrompt(sampleMeta);
    assert.ok(prompt.includes(DOC_OPSEC_ANALYSIS_PROMPT));
    assert.ok(prompt.includes('Author: jsmith-admin'));
    assert.ok(prompt.includes('Microsoft Word 2019 / Adobe PDF Library 15.0'));

    let capturedPath = '';
    let capturedBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      capturedPath = String(input);
      capturedBody = String(init?.body ?? '');
      return new Response(JSON.stringify(sampleMeta), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };

    const res = await runBackendDocMeta({
      url: 'https://example.com/briefing.pdf',
      fetchImpl: mockFetch,
    });
    assert.equal(capturedPath, '/api/osint/doc-meta');
    assert.deepEqual(JSON.parse(capturedBody), {
      url: 'https://example.com/briefing.pdf',
    });
    assert.equal(res.author, 'jsmith-admin');
    assert.equal(res.isScanned, false);
    assert.equal(res.ocrText, '');
  });

  it('supports local PDF base64 uploads via runBackendDocMeta and extractPdfMetadataFromBuffer', async () => {
    const localResult = await extractPdfMetadataFromBuffer(samplePdfBuffer, {
      url: 'local://uploaded.pdf',
      fileName: 'uploaded.pdf',
    });
    assert.equal(localResult.url, 'local://uploaded.pdf');
    assert.equal(localResult.fileName, 'uploaded.pdf');
    assert.equal(localResult.author, 'jsmith-admin');
    assert.equal(localResult.pageCount, 1);

    let capturedPath = '';
    let capturedBody = '';
    const uploadDataUrl = `data:application/pdf;base64,${samplePdfBuffer.toString('base64')}`;
    const res = await runBackendDocMeta({
      fileBase64: uploadDataUrl,
      fileName: 'uploaded.pdf',
      fetchImpl: async (input, init) => {
        capturedPath = String(input);
        capturedBody = String(init?.body ?? '');
        return new Response(JSON.stringify(localResult), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      },
    });

    assert.equal(capturedPath, '/api/osint/doc-meta');
    assert.deepEqual(JSON.parse(capturedBody), {
      fileBase64: uploadDataUrl,
      fileName: 'uploaded.pdf',
    });
    assert.equal(res.url, 'local://uploaded.pdf');
    assert.equal(res.fileName, 'uploaded.pdf');
    assert.equal(res.author, 'jsmith-admin');
  });

  it('triggers pdfjs-dist page render + OCR fallback when pdf-parse returns empty text and empty metadata, and extracts XMP blocks via exifreader', async () => {
    const xmpPacket =
      '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmlns:pdf="http://ns.adobe.com/pdf/1.3/" xmlns:dc="http://purl.org/dc/elements/1.1/"><xmp:CreatorTool>Canon ScanGear MF 4.2</xmp:CreatorTool><pdf:Producer>Adobe Acrobat Scan 24.0</pdf:Producer><dc:creator><rdf:Seq><rdf:li>operator_dhaka_03</rdf:li></rdf:Seq></dc:creator></rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>';

    const scannedObjects: string[] = [
      '1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Metadata 4 0 R >>\nendobj\n',
      '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
      '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 180] >>\nendobj\n',
      `4 0 obj\n<< /Type /Metadata /Subtype /XML /Length ${Buffer.byteLength(xmpPacket, 'utf8')} >>\nstream\n${xmpPacket}\nendstream\nendobj\n`,
    ];

    let body = '%PDF-1.4\n';
    const offsets: number[] = [0];
    for (const obj of scannedObjects) {
      offsets.push(Buffer.byteLength(body, 'utf8'));
      body += obj;
    }
    const xrefOffset = Buffer.byteLength(body, 'utf8');
    body += `xref\n0 ${scannedObjects.length + 1}\n0000000000 65535 f \n`;
    for (let i = 1; i <= scannedObjects.length; i++) {
      body += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
    }
    body += `trailer\n<< /Size ${scannedObjects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
    const scannedPdfBuffer = Buffer.from(body, 'utf8');

    let capturedRenderedPngHeader = '';
    const scannedResult = await extractPdfMetadataFromBuffer(scannedPdfBuffer, {
      url: 'https://example.com/scanned-nid.pdf',
      ocrRunner: async (imageBuffer) => {
        capturedRenderedPngHeader = imageBuffer.subarray(0, 8).toString('hex');
        return 'NATIONAL ID CARD\nName: Tanvir Ahmed\nDate of Birth: 14 Aug 1993\nID NO: 1993269123456';
      },
    });

    // Verify pdfjs-dist rendered page 1 to a genuine PNG image buffer
    assert.equal(capturedRenderedPngHeader, '89504e470d0a1a0a');
    assert.equal(scannedResult.isScanned, true);
    assert.ok(scannedResult.ocrText.includes('ID NO: 1993269123456'));

    // Verify exifreader extracted the XMP metadata block and backfilled fields
    assert.equal(scannedResult.creator, 'Canon ScanGear MF 4.2');
    assert.equal(scannedResult.producer, 'Adobe Acrobat Scan 24.0');
    assert.equal(scannedResult.author, 'operator_dhaka_03');
    assert.equal(
      scannedResult.xmpMetadata?.CreatorTool,
      'Canon ScanGear MF 4.2',
    );

    // Verify Step 3 LLM prompt includes both the new prompt and extracted OCR text
    const scannedPrompt = buildDocOpsecPrompt(scannedResult);
    assert.ok(scannedPrompt.includes(DOC_OPSEC_ANALYSIS_PROMPT));
    assert.ok(
      scannedPrompt.includes('If it is a scanned NID or license'),
    );
    assert.ok(scannedPrompt.includes('ID NO: 1993269123456'));
    assert.ok(scannedPrompt.includes('Canon ScanGear MF 4.2'));
  });
});

describe('DocMetaNode graph wiring', () => {
  it('allows SearchNode and WebNode to connect directly to DocMetaNode', () => {
    const searchNode = createOsintNode({
      nodeType: 'searchNode',
      index: 1,
      existingNodes: [],
    });
    const webNode = createOsintNode({
      nodeType: 'webNode',
      index: 2,
      existingNodes: [searchNode],
    });
    const docMetaNode = createOsintNode({
      nodeType: 'docMetaNode',
      index: 3,
      existingNodes: [searchNode, webNode],
    });
    const reportNode = createOsintNode({
      nodeType: 'reportNode',
      index: 4,
      existingNodes: [searchNode, webNode, docMetaNode],
    });

    const nodes = [searchNode, webNode, docMetaNode, reportNode];

    assert.equal(
      isValidOsintConnection(
        {
          source: searchNode.id,
          target: docMetaNode.id,
          sourceHandle: HANDLE_IDS.SEARCH_OUT,
          targetHandle: HANDLE_IDS.DOC_META_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: webNode.id,
          target: docMetaNode.id,
          sourceHandle: HANDLE_IDS.WEB_OUT,
          targetHandle: HANDLE_IDS.DOC_META_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: docMetaNode.id,
          target: reportNode.id,
          sourceHandle: HANDLE_IDS.DOC_META_OUT,
          targetHandle: HANDLE_IDS.REPORT_IN,
        },
        nodes,
      ),
      true,
    );
  });
});
