import { useMemo, useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  ExternalLink,
  History,
  Loader2,
  Search,
  Sparkles,
} from 'lucide-react';
import type { ArchiveNodeData } from '../../types/osint';
import { useCanvasStore } from '../../store/useCanvasStore';
import {
  HANDLE_IDS,
  resolveArchiveSourceForNode,
} from '../../utils/osintGraph';

function shortCaptureDate(formatted: string | null | undefined): string {
  if (!formatted) return '—';
  return formatted.slice(0, 10);
}

export function ArchiveNode({ id, data, selected }: NodeProps<ArchiveNodeData>) {
  const nodes = useCanvasStore((state) => state.nodes);
  const edges = useCanvasStore((state) => state.edges);
  const isChecking = useCanvasStore((state) =>
    Boolean(state.checkingArchiveIds[id]),
  );
  const isAnalyzing = useCanvasStore((state) =>
    Boolean(state.analyzingArchiveHistoryIds[id]),
  );
  const updateArchiveNodeData = useCanvasStore(
    (state) => state.updateArchiveNodeData,
  );
  const runArchiveForNode = useCanvasStore((state) => state.runArchiveForNode);
  const analyzeArchiveHistoryForNode = useCanvasStore(
    (state) => state.analyzeArchiveHistoryForNode,
  );

  const [lookupError, setLookupError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const resolvedSource = useMemo(
    () => resolveArchiveSourceForNode(id, nodes, edges),
    [id, nodes, edges],
  );

  const reconResult = data.reconResult ?? null;
  const historicalUrls = reconResult
    ? reconResult.urls
    : (data.snapshots ?? []).map((s) => ({
        timestamp: s.timestamp,
        formattedDate: s.formattedDate,
        originalUrl: s.originalUrl,
        archiveUrl: s.snapshotUrl,
        statusCode: s.statusCode,
        mimeType: s.mimeType,
      }));
  const totalUniqueUrls = reconResult
    ? reconResult.totalUniqueUrls
    : historicalUrls.length;
  const firstCaptureDate =
    reconResult?.firstCaptureDate ??
    (historicalUrls.length > 0 ? historicalUrls[0].formattedDate : null);
  const latestCaptureDate =
    reconResult?.latestCaptureDate ??
    (historicalUrls.length > 0
      ? historicalUrls[historicalUrls.length - 1].formattedDate
      : null);

  const placeholderUrl =
    resolvedSource?.suggestedUrl || 'example.com or https://site.org';

  const handleQueryArchive = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isChecking) return;
    setLookupError(null);
    setAiError(null);
    const outcome = await runArchiveForNode(id);
    if (!outcome.ok && outcome.error) {
      setLookupError(outcome.error);
    }
  };

  const handleAnalyzeHistory = async () => {
    if (isAnalyzing || totalUniqueUrls === 0) return;
    setAiError(null);
    const outcome = await analyzeArchiveHistoryForNode(id);
    if (!outcome.ok && outcome.error) {
      setAiError(outcome.error);
    }
  };

  return (
    <div
      data-testid={`archive-node-${id}`}
      data-has-source={resolvedSource ? 'true' : 'false'}
      data-snapshot-count={String(totalUniqueUrls)}
      className={`w-[340px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      <Handle
        id={HANDLE_IDS.ARCHIVE_IN}
        type="target"
        position={Position.Left}
        aria-label={`URL source input for ${data.title}`}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />
      <Handle
        id={HANDLE_IDS.ARCHIVE_OUT}
        type="source"
        position={Position.Right}
        aria-label={`Archive intel output for ${data.title}`}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <History
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) =>
            updateArchiveNodeData(id, { title: e.target.value })
          }
          aria-label="Archive Recon node title"
          placeholder="Wayback Archive"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          WAYBACK
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        <form onSubmit={handleQueryArchive} className="space-y-2">
          <div className="space-y-1">
            {resolvedSource?.suggestedUrl && !data.urlInput.trim() && (
              <div className="truncate font-mono text-[10px] text-gray-400">
                Detected from wire: {resolvedSource.suggestedUrl}
              </div>
            )}
            <input
              id={`archive-url-${id}`}
              type="text"
              value={data.urlInput}
              onChange={(e) => {
                setLookupError(null);
                updateArchiveNodeData(id, { urlInput: e.target.value });
              }}
              placeholder={placeholderUrl}
              aria-label="Target domain or URL"
              spellCheck={false}
              data-testid={`archive-url-input-${id}`}
              className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={
              isChecking ||
              (!data.urlInput.trim() && !resolvedSource?.suggestedUrl)
            }
            data-testid={`archive-check-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isChecking ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Querying Archive...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Query Archive</span>
              </>
            )}
          </button>
        </form>

        {lookupError && (
          <div
            role="alert"
            data-testid={`archive-error-${id}`}
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {lookupError}
          </div>
        )}

        {/* Empty Results */}
        {(data.hasQueried || data.lastCheckedUrl) &&
          !lookupError &&
          totalUniqueUrls === 0 && (
            <div
              data-testid={`archive-empty-results-${id}`}
              className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2 text-[11px] text-gray-400"
            >
              No Wayback Machine captures found for{' '}
              <span className="font-mono text-gray-300">
                {data.lastCheckedUrl || data.urlInput}
              </span>
              .
            </div>
          )}

        {/* Results: Overview + Historical URLs */}
        {totalUniqueUrls > 0 && (
          <div data-testid={`archive-results-${id}`} className="space-y-2.5">
            {/* Overview */}
            <div className="space-y-1.5 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2">
              <div className="text-[10px] font-medium uppercase tracking-wide text-gray-400">
                Overview
              </div>
              <div className="grid grid-cols-3 gap-1.5">
                <div className="rounded border border-gray-800 bg-gray-900 px-2 py-1">
                  <div className="text-[9px] uppercase tracking-wide text-gray-500">
                    First
                  </div>
                  <div
                    className="font-mono text-[10px] tabular-nums text-gray-100"
                    title={firstCaptureDate ?? undefined}
                  >
                    {shortCaptureDate(firstCaptureDate)}
                  </div>
                </div>

                <div className="rounded border border-gray-800 bg-gray-900 px-2 py-1">
                  <div className="text-[9px] uppercase tracking-wide text-gray-500">
                    Latest
                  </div>
                  <div
                    className="font-mono text-[10px] tabular-nums text-gray-100"
                    title={latestCaptureDate ?? undefined}
                  >
                    {shortCaptureDate(latestCaptureDate)}
                  </div>
                </div>

                <div className="rounded border border-gray-800 bg-gray-900 px-2 py-1">
                  <div className="text-[9px] uppercase tracking-wide text-gray-500">
                    Unique URLs
                  </div>
                  <div className="font-mono text-[11px] tabular-nums text-gray-100">
                    {totalUniqueUrls}
                  </div>
                </div>
              </div>
            </div>

            {/* Historical URLs List */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[10px] text-gray-400">
                <span className="font-medium uppercase tracking-wide">
                  Historical URLs
                </span>
                <span className="font-mono tabular-nums text-gray-500">
                  {historicalUrls.length} shown
                </span>
              </div>

              <ol
                data-testid={`archive-snapshots-${id}`}
                className="nodrag nowheel max-h-56 divide-y divide-gray-800 overflow-y-auto rounded-md border border-gray-800 bg-gray-950"
              >
                {historicalUrls.map((item, idx) => (
                  <li key={`${item.timestamp}-${idx}`}>
                    <a
                      href={item.archiveUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      data-testid={`archive-link-${id}-${idx}`}
                      className="group flex items-start justify-between gap-2 px-2.5 py-2 transition-colors hover:bg-gray-900"
                    >
                      <div className="min-w-0 flex-1 space-y-0.5">
                        <div className="flex items-center gap-1.5">
                          <span className="font-mono text-[10px] tabular-nums text-gray-300">
                            {shortCaptureDate(item.formattedDate)}
                          </span>
                          <span className="rounded border border-gray-800 bg-gray-900 px-1 py-0.5 font-mono text-[9px] text-gray-400">
                            {item.statusCode}
                          </span>
                          <span className="truncate font-mono text-[9px] text-gray-500">
                            {item.mimeType}
                          </span>
                        </div>
                        <p
                          className="truncate font-mono text-[10px] text-gray-200 group-hover:underline"
                          title={item.originalUrl}
                        >
                          {item.originalUrl}
                        </p>
                      </div>
                      <ExternalLink className="mt-0.5 h-3 w-3 shrink-0 text-gray-500 group-hover:text-gray-200" />
                    </a>
                  </li>
                ))}
              </ol>
            </div>
          </div>
        )}

        {/* LLM Synthesis: Historical Infrastructure Analysis */}
        {totalUniqueUrls > 0 && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzeHistory}
              disabled={isAnalyzing}
              data-testid={`archive-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing history...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze History</span>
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
                data-testid={`archive-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Historical Analysis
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
