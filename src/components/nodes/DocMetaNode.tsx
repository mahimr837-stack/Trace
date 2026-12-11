import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import { ExternalLink, FileScan, Loader2, Sparkles } from 'lucide-react';
import type { DocMetaNodeData } from '../../types/osint';
import { formatDocDate, formatFileSize } from '../../utils/docMeta';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

export function DocMetaNode({
  id,
  data,
  selected,
}: NodeProps<DocMetaNodeData>) {
  const updateDocMetaNodeData = useCanvasStore((s) => s.updateDocMetaNodeData);
  const runDocMetaForNode = useCanvasStore((s) => s.runDocMetaForNode);
  const analyzeDocContextForNode = useCanvasStore(
    (s) => s.analyzeDocContextForNode,
  );
  const isExtracting = useCanvasStore((s) => Boolean(s.extractingDocMetaIds[id]));
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingDocContextIds[id]),
  );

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
                <span>Extracting Metadata...</span>
              </>
            ) : (
              <>
                <FileScan className="h-3.5 w-3.5 text-gray-300" />
                <span>Extract Metadata</span>
              </>
            )}
          </button>
        </form>

        {extractError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {extractError}
          </div>
        )}

        {/* Key-Value Metadata Grid */}
        {result && (
          <div className="space-y-2">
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

            {/* File summary & original document link */}
            <div className="flex items-center justify-between gap-2 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-1.5 text-[10px] text-gray-400">
              <span className="truncate font-mono">
                {formatFileSize(result.fileSizeBytes)}
                {result.pageCount !== null
                  ? ` · ${result.pageCount} ${result.pageCount === 1 ? 'page' : 'pages'}`
                  : ''}
              </span>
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
            </div>
          </div>
        )}

        {/* LLM Synthesis: OPSEC Failure Analysis */}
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
                    OPSEC Analysis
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
