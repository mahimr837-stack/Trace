import {
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
  type FormEvent,
} from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import { ExternalLink, FileScan, Loader2, Sparkles, Upload } from 'lucide-react';
import type { DocMetaNodeData } from '../../types/osint';
import {
  formatDocDate,
  formatFileSize,
  MAX_DOC_META_BYTES,
  MAX_DOC_OCR_PREVIEW_CHARS,
} from '../../utils/docMeta';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';
import { IntelProvenanceBadge } from './IntelProvenanceBadge';

export function DocMetaNode({
  id,
  data,
  selected,
}: NodeProps<DocMetaNodeData>) {
  const updateDocMetaNodeData = useCanvasStore((s) => s.updateDocMetaNodeData);
  const runDocMetaForNode = useCanvasStore((s) => s.runDocMetaForNode);
  const runDocMetaUploadForNode = useCanvasStore(
    (s) => s.runDocMetaUploadForNode,
  );
  const analyzeDocContextForNode = useCanvasStore(
    (s) => s.analyzeDocContextForNode,
  );
  const isExtracting = useCanvasStore((s) => Boolean(s.extractingDocMetaIds[id]));
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingDocContextIds[id]),
  );

  const fileInputRef = useRef<HTMLInputElement>(null);
  const [isDragOver, setIsDragOver] = useState(false);
  const [extractError, setExtractError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const result = data.lastResult;
  const creatorProducer = result
    ? [result.creator, result.producer]
        .filter((v): v is string => Boolean(v && v.trim()))
        .filter(
          (val, idx, arr) =>
            arr.findIndex((other) => other.toLowerCase() === val.toLowerCase()) ===
            idx,
        )
        .join(' / ') || 'Unknown'
    : null;

  const xmpEntries = result?.xmpMetadata
    ? Object.entries(result.xmpMetadata)
    : [];
  const hasOcrText = Boolean(result?.ocrText && result.ocrText.trim());

  const processUploadedPdf = (file: File) => {
    if (isExtracting) return;
    const isPdf =
      file.type === 'application/pdf' || /\.pdf$/i.test(file.name);
    if (!isPdf) {
      setExtractError('Please select a valid PDF file (.pdf).');
      return;
    }
    if (file.size > MAX_DOC_META_BYTES) {
      setExtractError('PDF exceeds maximum allowed size of 10 MB.');
      return;
    }
    setExtractError(null);
    setAiError(null);

    const reader = new FileReader();
    reader.onload = async () => {
      if (typeof reader.result !== 'string') {
        setExtractError('Failed to read the selected PDF file.');
        return;
      }
      const res = await runDocMetaUploadForNode(id, {
        fileBase64: reader.result,
        fileName: file.name,
      });
      if (!res.ok && res.error) {
        setExtractError(res.error);
      }
    };
    reader.onerror = () => {
      setExtractError('Failed to read the selected PDF file.');
    };
    reader.readAsDataURL(file);
  };

  const handleFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (file) {
      processUploadedPdf(file);
    }
    event.target.value = '';
  };

  const handleDrop = (event: DragEvent<HTMLButtonElement>) => {
    event.preventDefault();
    event.stopPropagation();
    setIsDragOver(false);
    const file = event.dataTransfer.files?.[0];
    if (file) {
      processUploadedPdf(file);
    }
  };

  const handleExtract = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isExtracting) return;
    setExtractError(null);
    setAiError(null);
    const res = await runDocMetaForNode(id);
    if (!res.ok && res.error) {
      setExtractError(res.error);
    }
  };

  const handleAnalyzeContext = async () => {
    if (isAnalyzing || !result) return;
    setAiError(null);
    const res = await analyzeDocContextForNode(id);
    if (!res.ok && res.error) {
      setAiError(res.error);
    }
  };

  return (
    <div
      data-testid={`doc-meta-node-${id}`}
      className={`w-[350px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Target Handle */}
      <Handle
        id={HANDLE_IDS.DOC_META_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Source Handle */}
      <Handle
        id={HANDLE_IDS.DOC_META_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <FileScan
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateDocMetaNodeData(id, { title: e.target.value })}
          aria-label="Document Metadata node title"
          placeholder="Doc Metadata"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          PDF
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        <form onSubmit={handleExtract} className="space-y-2">
          <input
            type="text"
            data-testid={`doc-meta-url-input-${id}`}
            value={data.urlInput}
            onChange={(e) => {
              setExtractError(null);
              updateDocMetaNodeData(id, { urlInput: e.target.value });
            }}
            placeholder="https://example.com/document.pdf"
            aria-label="Document URL"
            className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
          />

          <button
            type="submit"
            disabled={isExtracting || !data.urlInput.trim()}
            data-testid={`doc-meta-extract-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isExtracting ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Extracting Metadata &amp; OCR...</span>
              </>
            ) : (
              <>
                <FileScan className="h-3.5 w-3.5 text-gray-300" />
                <span>Extract Metadata</span>
              </>
            )}
          </button>
        </form>

        {/* Local PDF upload / drag-and-drop */}
        <div>
          <input
            ref={fileInputRef}
            type="file"
            accept=".pdf,application/pdf"
            onChange={handleFileChange}
            data-testid={`doc-meta-file-input-${id}`}
            aria-label="Upload local PDF file"
            className="hidden"
          />
          <button
            type="button"
            disabled={isExtracting}
            onClick={() => fileInputRef.current?.click()}
            onDragOver={(e) => {
              e.preventDefault();
              e.stopPropagation();
              if (!isExtracting) setIsDragOver(true);
            }}
            onDragLeave={(e) => {
              e.preventDefault();
              e.stopPropagation();
              setIsDragOver(false);
            }}
            onDrop={handleDrop}
            data-testid={`doc-meta-upload-btn-${id}`}
            className={`nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-dashed px-3 py-1.5 text-[11px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 cursor-pointer ${
              isDragOver
                ? 'border-gray-400 bg-gray-800 text-gray-100'
                : 'border-gray-700 bg-gray-950 text-gray-300 hover:border-gray-500 hover:bg-gray-900 hover:text-gray-100'
            }`}
          >
            <Upload className="h-3.5 w-3.5 text-gray-400" />
            <span>Upload / Drop PDF (max 10 MB)</span>
          </button>
        </div>

        <IntelProvenanceBadge metadata={data.metadata} />

        {extractError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {extractError}
          </div>
        )}

        {/* Key-Value Metadata Grid & Scanned OCR Fallback */}
        {result && (
          <div className="space-y-2">
            {result.isScanned && (
              <div
                data-testid={`doc-meta-scanned-badge-${id}`}
                className="flex items-center justify-center rounded-md border border-yellow-700/80 bg-yellow-950/50 px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wide text-yellow-300"
              >
                SCANNED DOCUMENT (OCR APPLIED)
              </div>
            )}

            <div
              data-testid={`doc-meta-grid-${id}`}
              className="divide-y divide-gray-800 rounded-md border border-gray-800 bg-gray-950 text-[11px]"
            >
              <div className="grid grid-cols-[106px_1fr] items-baseline gap-2 px-2.5 py-1.5">
                <span className="font-medium text-gray-400">Author</span>
                <span
                  className={`min-w-0 break-words font-mono ${
                    result.author ? 'text-gray-100' : 'text-gray-500'
                  }`}
                >
                  {result.author ?? 'Not present'}
                </span>
              </div>

              <div className="grid grid-cols-[106px_1fr] items-baseline gap-2 px-2.5 py-1.5">
                <span className="font-medium text-gray-400">
                  Creator / Producer
                </span>
                <span
                  className={`min-w-0 break-words font-mono ${
                    creatorProducer && creatorProducer !== 'Unknown'
                      ? 'text-gray-100'
                      : 'text-gray-500'
                  }`}
                >
                  {creatorProducer}
                </span>
              </div>

              <div className="grid grid-cols-[106px_1fr] items-baseline gap-2 px-2.5 py-1.5">
                <span className="font-medium text-gray-400">Created Date</span>
                <span className="font-mono text-gray-200">
                  {formatDocDate(result.creationDate)}
                </span>
              </div>

              <div className="grid grid-cols-[106px_1fr] items-baseline gap-2 px-2.5 py-1.5">
                <span className="font-medium text-gray-400">Modified Date</span>
                <span className="font-mono text-gray-200">
                  {formatDocDate(result.modDate)}
                </span>
              </div>
            </div>

            {/* Extracted XMP Metadata Block (if present) */}
            {xmpEntries.length > 0 && (
              <div
                data-testid={`doc-meta-xmp-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2"
              >
                <div className="flex items-center justify-between">
                  <span className="text-[10px] font-medium uppercase tracking-wide text-gray-400">
                    XMP Metadata ({xmpEntries.length})
                  </span>
                </div>
                <div className="nodrag nowheel max-h-24 space-y-1 overflow-y-auto text-[10px]">
                  {xmpEntries.slice(0, 12).map(([key, val]) => (
                    <div
                      key={key}
                      className="grid grid-cols-[96px_1fr] items-baseline gap-1.5"
                    >
                      <span className="truncate text-gray-500">{key}</span>
                      <span className="min-w-0 break-words font-mono text-gray-300">
                        {val}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Extracted OCR Text Box (first 2000 characters) */}
            {hasOcrText && (
              <div
                data-testid={`doc-meta-ocr-box-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Extracted OCR Text
                  </span>
                  <span className="font-mono text-gray-500">
                    {Math.min(result.ocrText.length, MAX_DOC_OCR_PREVIEW_CHARS)}{' '}
                    chars
                  </span>
                </div>
                <pre className="nodrag nowheel max-h-36 overflow-y-auto whitespace-pre-wrap break-words rounded border border-gray-800/80 bg-gray-900/70 p-2 font-mono text-[11px] leading-relaxed text-gray-200">
                  {result.ocrText.slice(0, MAX_DOC_OCR_PREVIEW_CHARS)}
                </pre>
              </div>
            )}

            {/* File summary & original document link */}
            <div className="flex items-center justify-between gap-2 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-1.5 text-[10px] text-gray-400">
              <span className="truncate font-mono">
                {result.fileName ? `${result.fileName} · ` : ''}
                {formatFileSize(result.fileSizeBytes)}
                {result.pageCount !== null
                  ? ` · ${result.pageCount} ${result.pageCount === 1 ? 'page' : 'pages'}`
                  : ''}
              </span>
              {/^https?:\/\//i.test(result.url) ? (
                <a
                  href={result.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  data-testid={`doc-meta-original-link-${id}`}
                  className="nodrag inline-flex shrink-0 items-center gap-1 font-medium text-gray-200 underline-offset-2 hover:text-white hover:underline"
                >
                  <span>View Original</span>
                  <ExternalLink className="h-2.5 w-2.5 text-gray-400" />
                </a>
              ) : (
                <span
                  data-testid={`doc-meta-local-badge-${id}`}
                  className="shrink-0 font-mono text-gray-500"
                >
                  Local PDF
                </span>
              )}
            </div>
          </div>
        )}

        {/* LLM Synthesis: OPSEC & Document Contents Analysis */}
        {result && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzeContext}
              disabled={isAnalyzing}
              data-testid={`doc-meta-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing document context...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Document Context</span>
                </>
              )}
            </button>

            {aiError && (
              <div
                role="alert"
                className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
              >
                {aiError}
              </div>
            )}

            {data.aiAnalysis && (
              <div
                data-testid={`doc-meta-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Document &amp; OPSEC Analysis
                  </span>
                  {data.aiModelUsed && (
                    <span className="truncate pl-2 font-mono text-gray-500">
                      {data.aiModelUsed}
                    </span>
                  )}
                </div>
                <div className="nodrag nowheel max-h-48 overflow-y-auto whitespace-pre-wrap text-[11px] leading-relaxed text-gray-200">
                  {data.aiAnalysis}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
