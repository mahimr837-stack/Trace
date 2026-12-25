import DOMPurify from 'dompurify';
import { marked } from 'marked';

export const REPORT_DOMPURIFY_CONFIG = {
  USE_PROFILES: { html: true },
  FORBID_TAGS: [
    'script',
    'style',
    'iframe',
    'object',
    'embed',
    'form',
    'input',
    'button',
  ],
  FORBID_ATTR: ['style', 'srcset', 'formaction', 'onerror', 'onload'],
};

let cachedWindow: unknown = null;
let cachedPurifier: { sanitize: (dirty: string, cfg?: object) => string } | null =
  null;

function getDomPurifyInstance(): {
  sanitize: (dirty: string, cfg?: object) => string;
} {
  if (typeof DOMPurify?.sanitize === 'function') {
    return DOMPurify as unknown as {
      sanitize: (dirty: string, cfg?: object) => string;
    };
  }
  const win = typeof globalThis !== 'undefined' ? (globalThis as { window?: unknown }).window : undefined;
  if (win && typeof DOMPurify === 'function') {
    if (cachedWindow !== win || !cachedPurifier) {
      cachedPurifier = (
        DOMPurify as unknown as (
          w: unknown,
        ) => { sanitize: (dirty: string, cfg?: object) => string }
      )(win);
      cachedWindow = win;
    }
    return cachedPurifier;
  }
  throw new Error(
    'DOMPurify requires a browser/DOM window to sanitize untrusted HTML safely.',
  );
}

export interface PdfPageSlice {
  pageIndex: number;
  sourceY: number;
  sourceHeight: number;
  renderWidthMm: number;
  renderHeightMm: number;
}

const A4_WIDTH_MM = 210;
const A4_HEIGHT_MM = 297;
const DEFAULT_MARGIN_MM = 12;
const PRINT_CONTAINER_WIDTH_PX = 794; // ~A4 width at 96 DPI

/**
 * Formats a clean PDF filename like `Trace_Dossier_YYYY-MM-DD.pdf`.
 */
export function buildPdfFilename(date = new Date()): string {
  const year = date.getUTCFullYear();
  const month = String(date.getUTCMonth() + 1).padStart(2, '0');
  const day = String(date.getUTCDate()).padStart(2, '0');
  return `Trace_Dossier_${year}-${month}-${day}.pdf`;
}

/**
 * Sanitizes untrusted OSINT report HTML with DOMPurify before inserting into the DOM.
 */
export function sanitizeReportHtml(rawHtml: string): string {
  const purifier = getDomPurifyInstance();
  return purifier.sanitize(rawHtml ?? '', REPORT_DOMPURIFY_CONFIG);
}

/**
 * Converts Markdown dossier text into sanitized HTML using `marked`.
 */
export function markdownToReportHtml(markdown: string): string {
  const rendered = marked.parse(markdown ?? '', {
    async: false,
    gfm: true,
    breaks: true,
  });
  const htmlString = typeof rendered === 'string' ? rendered : '';
  return sanitizeReportHtml(htmlString);
}

/**
 * Wraps sanitized HTML inside a crisp, print-ready light-mode document template
 * using explicit hex colors (avoiding Tailwind v4 oklch() incompatibilities with html2canvas).
 */
export function buildPrintableReportHtml(htmlContent: string): string {
  const safeBody = sanitizeReportHtml(htmlContent);
  return `
    <div class="trace-pdf-root" style="box-sizing:border-box;width:${PRINT_CONTAINER_WIDTH_PX}px;background:#ffffff;color:#111827;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:13px;line-height:1.6;padding:36px 42px;word-wrap:break-word;overflow-wrap:anywhere;">
      <style>
        .trace-pdf-root * { box-sizing: border-box; color: #111827; border-color: #d1d5db; }
        .trace-pdf-root h1 { font-family: Georgia, 'Times New Roman', serif; font-size: 24px; font-weight: 700; margin: 0 0 12px 0; padding-bottom: 10px; border-bottom: 2px solid #111827; color: #000000; }
        .trace-pdf-root h2 { font-family: Georgia, 'Times New Roman', serif; font-size: 16px; font-weight: 700; margin: 22px 0 8px 0; padding-bottom: 4px; border-bottom: 1px solid #d1d5db; text-transform: uppercase; letter-spacing: 0.04em; color: #111827; }
        .trace-pdf-root h3 { font-size: 14px; font-weight: 700; margin: 16px 0 6px 0; color: #111827; }
        .trace-pdf-root p { margin: 0 0 10px 0; color: #1f2937; }
        .trace-pdf-root ul, .trace-pdf-root ol { margin: 4px 0 12px 0; padding-left: 20px; }
        .trace-pdf-root li { margin: 0 0 4px 0; color: #1f2937; }
        .trace-pdf-root strong { font-weight: 700; color: #000000; }
        .trace-pdf-root em { font-style: italic; color: #4b5563; }
        .trace-pdf-root hr { border: 0; border-top: 1px solid #d1d5db; margin: 16px 0; }
        .trace-pdf-root code { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 11px; background: #f3f4f6; color: #111827; padding: 1px 4px; border: 1px solid #e5e7eb; border-radius: 3px; word-break: break-all; }
        .trace-pdf-root pre { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 11px; background: #f9fafb; color: #111827; padding: 10px 12px; border: 1px solid #d1d5db; border-radius: 4px; white-space: pre-wrap; word-break: break-all; margin: 8px 0 12px 0; }
        .trace-pdf-root pre code { background: transparent; border: 0; padding: 0; }
        .trace-pdf-root blockquote { margin: 8px 0 12px 0; padding: 6px 12px; border-left: 3px solid #9ca3af; background: #f9fafb; color: #374151; }
        .trace-pdf-root a { color: #111827; text-decoration: underline; }
      </style>
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;font-size:10px;letter-spacing:0.08em;text-transform:uppercase;color:#6b7280;">
        <span style="color:#6b7280;font-weight:600;">TRACE // INTELLIGENCE DOSSIER</span>
        <span style="color:#6b7280;">CONFIDENTIAL OSINT BRIEF</span>
      </div>
      ${safeBody}
    </div>
  `.trim();
}

/**
 * Computes clean page slice coordinates for splitting a tall rendered HTML canvas
 * across one or more A4 PDF pages with uniform margins.
 */
export function computePdfPageSlices(params: {
  canvasWidth: number;
  canvasHeight: number;
  pageWidthMm?: number;
  pageHeightMm?: number;
  marginMm?: number;
}): PdfPageSlice[] {
  const pageWidthMm = params.pageWidthMm ?? A4_WIDTH_MM;
  const pageHeightMm = params.pageHeightMm ?? A4_HEIGHT_MM;
  const marginMm = params.marginMm ?? DEFAULT_MARGIN_MM;

  if (params.canvasWidth <= 0 || params.canvasHeight <= 0) {
    return [];
  }

  const contentWidthMm = pageWidthMm - marginMm * 2;
  const contentHeightMm = pageHeightMm - marginMm * 2;
  const pxPerMm = params.canvasWidth / contentWidthMm;
  const maxSliceHeightPx = Math.max(1, Math.floor(contentHeightMm * pxPerMm));

  const slices: PdfPageSlice[] = [];
  let offsetY = 0;
  let pageIndex = 0;

  while (offsetY < params.canvasHeight) {
    const sliceHeightPx = Math.min(
      maxSliceHeightPx,
      params.canvasHeight - offsetY,
    );
    slices.push({
      pageIndex,
      sourceY: offsetY,
      sourceHeight: sliceHeightPx,
      renderWidthMm: contentWidthMm,
      renderHeightMm: sliceHeightPx / pxPerMm,
    });
    offsetY += sliceHeightPx;
    pageIndex += 1;
  }

  return slices;
}

/**
 * Renders HTML (or Markdown) content into a hidden light-mode DOM container,
 * captures it with `html2canvas`, paginates cleanly into a multi-page A4 `jsPDF`
 * document, and triggers a browser download.
 */
export async function exportReportToPdf(
  htmlContent: string,
  filename = buildPdfFilename(),
): Promise<void> {
  if (typeof document === 'undefined') {
    throw new Error('PDF export is only available in a browser environment.');
  }

  const normalizedFilename = filename.trim().endsWith('.pdf')
    ? filename.trim()
    : `${filename.trim() || buildPdfFilename().replace(/\.pdf$/, '')}.pdf`;

  const [{ default: html2canvas }, { jsPDF }] = await Promise.all([
    import('html2canvas'),
    import('jspdf'),
  ]);

  const container = document.createElement('div');
  container.setAttribute('data-trace-pdf-export', 'true');
  container.style.position = 'fixed';
  container.style.left = '-10000px';
  container.style.top = '0';
  container.style.zIndex = '-1';
  container.style.background = '#ffffff';
  container.style.color = '#111827';
  container.innerHTML = buildPrintableReportHtml(htmlContent);

  document.body.appendChild(container);

  try {
    const targetEl =
      (container.firstElementChild as HTMLElement | null) ?? container;

    const canvas = await html2canvas(targetEl, {
      scale: 2,
      backgroundColor: '#ffffff',
      useCORS: true,
      logging: false,
      onclone: (clonedDoc) => {
        // Strip external app stylesheets containing oklch() colors so html2canvas renders cleanly
        const styleNodes = clonedDoc.querySelectorAll(
          'link[rel="stylesheet"], style',
        );
        styleNodes.forEach((node) => {
          if (!node.closest('[data-trace-pdf-export="true"]')) {
            node.remove();
          }
        });
        clonedDoc.documentElement.style.background = '#ffffff';
        clonedDoc.body.style.background = '#ffffff';
        clonedDoc.body.style.margin = '0';
      },
    });

    const slices = computePdfPageSlices({
      canvasWidth: canvas.width,
      canvasHeight: canvas.height,
      pageWidthMm: A4_WIDTH_MM,
      pageHeightMm: A4_HEIGHT_MM,
      marginMm: DEFAULT_MARGIN_MM,
    });

    const pdf = new jsPDF({
      orientation: 'portrait',
      unit: 'mm',
      format: 'a4',
      compress: true,
    });

    if (slices.length === 0) {
      pdf.save(normalizedFilename);
      return;
    }

    const pageCanvas = document.createElement('canvas');
    const ctx = pageCanvas.getContext('2d');
    if (!ctx) {
      throw new Error('Canvas 2D context unavailable for PDF pagination.');
    }

    for (const slice of slices) {
      if (slice.pageIndex > 0) {
        pdf.addPage('a4', 'portrait');
      }

      pageCanvas.width = canvas.width;
      pageCanvas.height = slice.sourceHeight;
      ctx.fillStyle = '#ffffff';
      ctx.fillRect(0, 0, pageCanvas.width, pageCanvas.height);
      ctx.drawImage(
        canvas,
        0,
        slice.sourceY,
        canvas.width,
        slice.sourceHeight,
        0,
        0,
        canvas.width,
        slice.sourceHeight,
      );

      const pageImgData = pageCanvas.toDataURL('image/png');
      pdf.addImage(
        pageImgData,
        'PNG',
        DEFAULT_MARGIN_MM,
        DEFAULT_MARGIN_MM,
        slice.renderWidthMm,
        slice.renderHeightMm,
      );
    }

    pdf.save(normalizedFilename);
  } finally {
    container.remove();
  }
}
