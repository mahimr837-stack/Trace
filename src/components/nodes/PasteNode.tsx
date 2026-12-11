import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  Clipboard,
  ExternalLink,
  Loader2,
  Search,
  Sparkles,
} from 'lucide-react';
import type { PasteNodeData } from '../../types/osint';
import { buildPastebinViewUrl } from '../../utils/pasteIntel';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

export function PasteNode({ id, data, selected }: NodeProps<PasteNodeData>) {
  const updatePasteNodeData = useCanvasStore((s) => s.updatePasteNodeData);
  const runPasteSearchForNode = useCanvasStore((s) => s.runPasteSearchForNode);
  const analyzePasteLeakForNode = useCanvasStore(
    (s) => s.analyzePasteLeakForNode,
  );
  const isSearching = useCanvasStore((s) => Boolean(s.searchingPasteIds[id]));
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingPasteLeakIds[id]),
  );

  const [searchError, setSearchError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const result = data.lastResult;

  const handleSearch = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isSearching) return;
    setSearchError(null);
    setAiError(null);
    const res = await runPasteSearchForNode(id);
    if (!res.ok && res.error) {
      setSearchError(res.error);
    }
  };

  const handleAnalyzeLeak = async () => {
    if (isAnalyzing || !result || result.pastes.length === 0) return;
    setAiError(null);
    const res = await analyzePasteLeakForNode(id);
    if (!res.ok && res.error) {
      setAiError(res.error);
    }
  };

  return (
    <div
      data-testid={`paste-node-${id}`}
      className={`w-[360px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Target Handle */}
      <Handle
        id={HANDLE_IDS.PASTE_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Source Handle */}
      <Handle
        id={HANDLE_IDS.PASTE_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <Clipboard
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updatePasteNodeData(id, { title: e.target.value })}
          aria-label="Paste Intel node title"
          placeholder="Paste Intel"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          PASTE
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        <form onSubmit={handleSearch} className="space-y-2">
          <input
            type="text"
            data-testid={`paste-query-input-${id}`}
            value={data.queryInput}
            onChange={(e) => {
              setSearchError(null);
              updatePasteNodeData(id, { queryInput: e.target.value });
            }}
            placeholder="email, domain, or IP (e.g. target@corp.com)"
            aria-label="Pastebin search query"
            className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
          />

          <button
            type="submit"
            disabled={isSearching || !data.queryInput.trim()}
            data-testid={`paste-search-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isSearching ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Searching Pastes...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Search Pastes</span>
              </>
            )}
          </button>
        </form>

        {searchError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {searchError}
          </div>
        )}

        {/* Paste Results */}
        {result && (
          <div className="space-y-2">
            {/* Overview */}
            <div
              data-testid={`paste-overview-${id}`}
              className="flex items-center justify-between rounded-md border border-gray-800 bg-gray-950 px-2.5 py-1.5 text-[11px]"
            >
              <span className="font-medium text-gray-400">
                Total Pastes Found
              </span>
              <span className="font-mono font-medium tabular-nums text-gray-100">
                {result.totalFound}
                {result.pastes.length > 0 &&
                result.totalFound > result.pastes.length
                  ? ` (top ${result.pastes.length})`
                  : ''}
              </span>
            </div>

            {result.pastes.length > 0 ? (
              <ul
                data-testid={`paste-list-${id}`}
                className="nodrag nowheel max-h-64 space-y-2 overflow-y-auto pr-0.5"
              >
                {result.pastes.map((paste) => (
                  <li
                    key={paste.id}
                    className="space-y-1.5 rounded-md border border-gray-800 bg-gray-950 p-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <a
                        href={buildPastebinViewUrl(paste.id)}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="nodrag inline-flex items-center gap-1 font-mono text-[11px] font-medium text-gray-100 underline-offset-2 hover:underline"
                      >
                        <span>{paste.id}</span>
                        <ExternalLink className="h-2.5 w-2.5 text-gray-400" />
                      </a>
                      <span className="truncate font-mono text-[10px] text-gray-500">
                        {paste.time}
                      </span>
                    </div>

                    {paste.tags.length > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {paste.tags.map((tag, idx) => (
                          <span
                            key={`${tag}-${idx}`}
                            className="rounded border border-gray-700 bg-gray-800 px-1.5 py-0.5 font-mono text-[10px] leading-none text-gray-300"
                          >
                            {tag}
                          </span>
                        ))}
                      </div>
                    )}

                    <pre className="nodrag nowheel max-h-36 overflow-auto whitespace-pre-wrap break-all rounded border border-gray-800 bg-gray-900 p-2 font-mono text-[10px] leading-relaxed text-gray-300">
                      {paste.rawText || 'Raw paste text unavailable.'}
                    </pre>
                  </li>
                ))}
              </ul>
            ) : (
              <div
                data-testid={`paste-empty-${id}`}
                className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2 text-[11px] text-gray-400"
              >
                No public Pastebin dumps found for{' '}
                <span className="font-mono text-gray-300">{result.query}</span>.
              </div>
            )}
          </div>
        )}

        {/* LLM Synthesis: Leak Analysis */}
        {result && result.pastes.length > 0 && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzeLeak}
              disabled={isAnalyzing}
              data-testid={`paste-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing leak...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Leak</span>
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
                data-testid={`paste-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Leak Analysis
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
