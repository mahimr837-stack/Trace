import { useMemo, useState, type ReactNode } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  ChevronDown,
  Download,
  FileCode2,
  FileDown,
  FileSpreadsheet,
  FileText,
  Loader2,
  Sparkles,
} from 'lucide-react';
import type { ReportNodeData } from '../../types/osint';
import {
  buildExportFilename,
  collectUpstreamNodesForReport,
  triggerBrowserDownload,
} from '../../utils/reportDossier';
import {
  buildPdfFilename,
  exportReportToPdf,
  markdownToReportHtml,
} from '../../utils/pdfExport';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

function renderInlineMarkdown(text: string): ReactNode[] {
  const tokens = text.split(/(\*\*[^*]+\*\*|`[^`]+`|_[^_]+_)/g);
  return tokens.map((token, idx) => {
    if (token.startsWith('**') && token.endsWith('**') && token.length > 4) {
      return (
        <strong key={idx} className="font-semibold text-gray-100">
          {token.slice(2, -2)}
        </strong>
      );
    }
    if (token.startsWith('`') && token.endsWith('`') && token.length > 2) {
      return (
        <code
          key={idx}
          className="rounded border border-gray-800 bg-gray-900 px-1 py-0.5 font-mono text-[10px] text-gray-200"
        >
          {token.slice(1, -1)}
        </code>
      );
    }
    if (token.startsWith('_') && token.endsWith('_') && token.length > 2) {
      return (
        <em key={idx} className="italic text-gray-400">
          {token.slice(1, -1)}
        </em>
      );
    }
    return token;
  });
}

function FormattedMarkdownPreview({ markdown }: { markdown: string }) {
  const lines = markdown.split('\n');
  const blocks: ReactNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    if (trimmed === '---' || trimmed === '***') {
      blocks.push(<hr key={`hr-${i}`} className="my-2 border-gray-800" />);
      i += 1;
      continue;
    }

    if (trimmed.startsWith('### ')) {
      blocks.push(
        <h3
          key={`h3-${i}`}
          className="mt-2.5 text-[11px] font-semibold text-gray-100"
        >
          {renderInlineMarkdown(trimmed.slice(4))}
        </h3>,
      );
      i += 1;
      continue;
    }

    if (trimmed.startsWith('## ')) {
      blocks.push(
        <h2
          key={`h2-${i}`}
          className="mt-3 border-b border-gray-800 pb-1 text-xs font-semibold uppercase tracking-wide text-gray-200"
        >
          {renderInlineMarkdown(trimmed.slice(3))}
        </h2>,
      );
      i += 1;
      continue;
    }

    if (trimmed.startsWith('# ')) {
      blocks.push(
        <h1
          key={`h1-${i}`}
          className="text-sm font-semibold text-gray-100"
        >
          {renderInlineMarkdown(trimmed.slice(2))}
        </h1>,
      );
      i += 1;
      continue;
    }

    if (/^(?:[-*]|\d+\.)\s+/.test(trimmed)) {
      const listItems: Array<{ text: string; indent: boolean; key: number }> = [];
      while (i < lines.length && /^(?:[-*]|\d+\.)\s+/.test(lines[i].trim())) {
        const rawLine = lines[i];
        const indent = rawLine.startsWith('  ');
        const cleaned = rawLine.trim().replace(/^(?:[-*]|\d+\.)\s+/, '');
        listItems.push({ text: cleaned, indent, key: i });
        i += 1;
      }
      blocks.push(
        <ul key={`ul-${listItems[0].key}`} className="space-y-1">
          {listItems.map((item) => (
            <li
              key={item.key}
              className={`flex items-start gap-1.5 text-[11px] leading-relaxed text-gray-300 ${
                item.indent ? 'pl-3 text-[10px] text-gray-400' : ''
              }`}
            >
              <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-gray-500" />
              <span className="min-w-0 break-words">
                {renderInlineMarkdown(item.text)}
              </span>
            </li>
          ))}
        </ul>,
      );
      continue;
    }

    blocks.push(
      <p
        key={`p-${i}`}
        className="break-words text-[11px] leading-relaxed text-gray-300"
      >
        {renderInlineMarkdown(trimmed)}
      </p>,
    );
    i += 1;
  }

  return <div className="space-y-1.5">{blocks}</div>;
}

export function ReportNode({ id, data, selected }: NodeProps<ReportNodeData>) {
  const nodes = useCanvasStore((s) => s.nodes);
  const edges = useCanvasStore((s) => s.edges);
  const updateReportNodeData = useCanvasStore((s) => s.updateReportNodeData);
  const generateReportDossierForNode = useCanvasStore(
    (s) => s.generateReportDossierForNode,
  );
  const isGenerating = useCanvasStore((s) =>
    Boolean(s.generatingReportIds[id]),
  );

  const [reportError, setReportError] = useState<string | null>(null);
  const [exportMenuOpen, setExportMenuOpen] = useState(false);
  const [isExportingPdf, setIsExportingPdf] = useState(false);

  const upstreamCount = useMemo(
    () => collectUpstreamNodesForReport(id, nodes, edges).length,
    [id, nodes, edges],
  );

  const hasReport = Boolean(data.markdownReport && data.compiledDossier);

  const handleGenerate = async () => {
    if (isGenerating) return;
    setReportError(null);
    setExportMenuOpen(false);
    const res = await generateReportDossierForNode(id);
    if (!res.ok && res.error) {
      setReportError(res.error);
    }
  };

  const handleExportMarkdown = () => {
    if (!data.markdownReport) return;
    const filename = buildExportFilename(
      data.compiledDossier?.title || data.title || 'intelligence-dossier',
      'md',
    );
    triggerBrowserDownload(
      data.markdownReport,
      filename,
      'text/markdown;charset=utf-8',
    );
    setExportMenuOpen(false);
  };

  const handleExportJson = () => {
    if (!data.compiledDossier) return;
    const filename = buildExportFilename(
      data.compiledDossier.title || data.title || 'intelligence-dossier',
      'json',
    );
    triggerBrowserDownload(
      JSON.stringify(data.compiledDossier, null, 2),
      filename,
      'application/json;charset=utf-8',
    );
    setExportMenuOpen(false);
  };

  const handleExportPdf = async () => {
    if (!data.markdownReport || isExportingPdf) return;
    setExportMenuOpen(false);
    setReportError(null);
    setIsExportingPdf(true);
    try {
      const htmlContent = markdownToReportHtml(data.markdownReport);
      await exportReportToPdf(htmlContent, buildPdfFilename());
    } catch (error) {
      setReportError(
        error instanceof Error
          ? `PDF export failed: ${error.message}`
          : 'Failed to export report as PDF.',
      );
    } finally {
      setIsExportingPdf(false);
    }
  };

  return (
    <div
      data-testid={`report-node-${id}`}
      className={`w-[420px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Single Input Handle accepting all upstream intel nodes */}
      <Handle
        id={HANDLE_IDS.REPORT_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <FileDown
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateReportNodeData(id, { title: e.target.value })}
          aria-label="Report node title"
          placeholder="Intelligence Dossier"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          REPORT
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        {/* Upstream Status Bar */}
        <div className="flex items-center justify-between rounded-md border border-gray-800 bg-gray-950 px-2.5 py-1.5 text-[11px]">
          <span className="text-gray-400">Connected Sources</span>
          <span
            data-testid={`report-upstream-count-${id}`}
            className="font-mono tabular-nums text-gray-200"
          >
            {upstreamCount} {upstreamCount === 1 ? 'node' : 'nodes'}
          </span>
        </div>

        {/* Action Row: Generate Dossier + Export Menu */}
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleGenerate}
            disabled={isGenerating || upstreamCount === 0}
            data-testid={`report-generate-btn-${id}`}
            className="nodrag flex flex-1 items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isGenerating ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Generating Dossier...</span>
              </>
            ) : (
              <>
                <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                <span>Generate Dossier</span>
              </>
            )}
          </button>

          <div className="relative">
            <button
              type="button"
              onClick={() => setExportMenuOpen((prev) => !prev)}
              disabled={!hasReport || isExportingPdf}
              data-testid={`report-export-btn-${id}`}
              aria-expanded={exportMenuOpen}
              aria-haspopup="menu"
              className="nodrag inline-flex items-center gap-1 rounded-md border border-gray-700 bg-gray-800 px-2.5 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isExportingPdf ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Generating PDF...</span>
                </>
              ) : (
                <>
                  <Download className="h-3.5 w-3.5 text-gray-300" />
                  <span>Export</span>
                  <ChevronDown className="h-3 w-3 text-gray-400" />
                </>
              )}
            </button>

            {exportMenuOpen && hasReport && !isExportingPdf && (
              <div
                role="menu"
                data-testid={`report-export-menu-${id}`}
                className="nodrag absolute right-0 z-20 mt-1 w-40 overflow-hidden rounded-md border border-gray-700 bg-gray-900 py-1"
              >
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => void handleExportPdf()}
                  data-testid={`report-export-pdf-${id}`}
                  className="flex w-full items-center gap-2 px-2.5 py-1.5 text-left text-[11px] text-gray-200 transition-colors hover:bg-gray-800"
                >
                  <FileSpreadsheet className="h-3.5 w-3.5 text-gray-400" />
                  <span>PDF (.pdf)</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onClick={handleExportMarkdown}
                  data-testid={`report-export-md-${id}`}
                  className="flex w-full items-center gap-2 px-2.5 py-1.5 text-left text-[11px] text-gray-200 transition-colors hover:bg-gray-800"
                >
                  <FileText className="h-3.5 w-3.5 text-gray-400" />
                  <span>Markdown (.md)</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onClick={handleExportJson}
                  data-testid={`report-export-json-${id}`}
                  className="flex w-full items-center gap-2 px-2.5 py-1.5 text-left text-[11px] text-gray-200 transition-colors hover:bg-gray-800"
                >
                  <FileCode2 className="h-3.5 w-3.5 text-gray-400" />
                  <span>Raw JSON (.json)</span>
                </button>
              </div>
            )}
          </div>
        </div>

        {reportError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {reportError}
          </div>
        )}

        {/* Placeholder before generation */}
        {!hasReport && (
          <div className="rounded-md border border-gray-800 bg-gray-950 px-3 py-4 text-center text-[11px] text-gray-500">
            Wire upstream intel nodes into this report and click{' '}
            <span className="text-gray-300">Generate Dossier</span> to compile
            and synthesize findings.
          </div>
        )}

        {/* Formatted Scrollable Markdown Preview */}
        {hasReport && data.markdownReport && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[10px] text-gray-400">
              <span className="font-medium uppercase tracking-wide text-gray-300">
                Dossier Preview
              </span>
              {data.aiModelUsed && (
                <span className="truncate pl-2 font-mono text-gray-500">
                  {data.aiModelUsed}
                </span>
              )}
            </div>

            <div
              data-testid={`report-markdown-preview-${id}`}
              className="nodrag nowheel max-h-80 overflow-y-auto rounded-md border border-gray-800 bg-gray-950 p-3"
            >
              <FormattedMarkdownPreview markdown={data.markdownReport} />
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
