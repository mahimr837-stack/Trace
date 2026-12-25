import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { JSDOM } from 'jsdom';

// Provide a real DOM window so DOMPurify executes authoritatively in Node unit tests.
const testDom = new JSDOM('');
if (typeof (globalThis as { window?: unknown }).window === 'undefined') {
  (globalThis as { window?: unknown }).window = testDom.window;
}

import {
  buildPdfFilename,
  buildPrintableReportHtml,
  computePdfPageSlices,
  markdownToReportHtml,
  sanitizeReportHtml,
} from './pdfExport';

describe('pdfExport formatting & Markdown conversion', () => {
  it('builds Trace_Dossier_YYYY-MM-DD.pdf filename in UTC', () => {
    const filename = buildPdfFilename(new Date('2026-12-11T15:30:00.000Z'));
    assert.equal(filename, 'Trace_Dossier_2026-12-11.pdf');
  });

  it('converts Markdown dossier to HTML with marked and strips unsafe scripts', () => {
    const md = [
      '# Operation Alpha',
      '',
      '## Executive Summary',
      '',
      '- **Target:** `example.com`',
      '- Risk: **High**',
      '',
      '<script>alert("xss")</script>',
      '<a href="javascript:evil()" onclick="steal()">link</a>',
    ].join('\n');

    const html = markdownToReportHtml(md);
    assert.ok(html.includes('<h1>Operation Alpha</h1>'));
    assert.ok(html.includes('<h2>Executive Summary</h2>'));
    assert.ok(html.includes('<strong>Target:</strong>'));
    assert.ok(html.includes('<code>example.com</code>'));
    assert.equal(html.toLowerCase().includes('<script'), false);
    assert.equal(html.toLowerCase().includes('onclick'), false);
    assert.equal(html.toLowerCase().includes('javascript:'), false);
  });

  it('wraps HTML in a light-mode white-background / black-text printable shell', () => {
    const printable = buildPrintableReportHtml('<h1>Report</h1><p>Body</p>');
    assert.ok(printable.includes('background:#ffffff'));
    assert.ok(printable.includes('color:#111827'));
    assert.ok(printable.includes('TRACE // INTELLIGENCE DOSSIER'));
    assert.ok(printable.includes('<h1>Report</h1><p>Body</p>'));
    assert.equal(
      sanitizeReportHtml('<iframe src="https://evil.test"></iframe><p>Safe</p>'),
      '<p>Safe</p>',
    );
  });

  it('neutralizes regex-bypass DOM XSS vectors via DOMPurify', () => {
    const nasty = [
      '<img/src="x" onerror="alert(1)">',
      '<svg onload="alert(2)"><animate onbegin="alert(3)"></animate></svg>',
      '<form action="https://evil.test"><input name="k"><button formaction="javascript:alert(4)">go</button></form>',
      '<style>body{display:none}</style>',
      '<p style="color:red" onclick="evil()">Keep text</p>',
      '<img src="https://example.com/a.png" srcset="https://evil.test/b.png 2x">',
    ].join('');

    const cleaned = sanitizeReportHtml(nasty);
    assert.equal(cleaned.toLowerCase().includes('onerror'), false);
    assert.equal(cleaned.toLowerCase().includes('onload'), false);
    assert.equal(cleaned.toLowerCase().includes('onbegin'), false);
    assert.equal(cleaned.toLowerCase().includes('onclick'), false);
    assert.equal(cleaned.toLowerCase().includes('formaction'), false);
    assert.equal(cleaned.toLowerCase().includes('javascript:'), false);
    assert.equal(cleaned.toLowerCase().includes('<svg'), false);
    assert.equal(cleaned.toLowerCase().includes('<form'), false);
    assert.equal(cleaned.toLowerCase().includes('<style'), false);
    assert.equal(cleaned.toLowerCase().includes('style='), false);
    assert.equal(cleaned.toLowerCase().includes('srcset='), false);
    assert.ok(cleaned.includes('Keep text'));
  });

  it('calculates single-page and multi-page A4 canvas slice dimensions accurately', () => {
    const single = computePdfPageSlices({
      canvasWidth: 1588,
      canvasHeight: 1000,
    });
    assert.equal(single.length, 1);
    assert.equal(single[0]?.pageIndex, 0);
    assert.equal(single[0]?.sourceY, 0);
    assert.equal(single[0]?.sourceHeight, 1000);
    assert.equal(single[0]?.renderWidthMm, 186);

    const multi = computePdfPageSlices({
      canvasWidth: 1588,
      canvasHeight: 6000,
    });
    assert.ok(multi.length >= 3);
    const totalSlicedPx = multi.reduce((sum, s) => sum + s.sourceHeight, 0);
    assert.equal(totalSlicedPx, 6000);
    assert.equal(multi[1]?.sourceY, multi[0]?.sourceHeight);
  });
});
