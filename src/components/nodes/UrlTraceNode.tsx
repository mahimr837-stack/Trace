import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import { ExternalLink, Loader2, Route, Sparkles } from 'lucide-react';
import type { UrlTraceNodeData } from '../../types/osint';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';
import { IntelProvenanceBadge } from './IntelProvenanceBadge';

function statusCodeClass(status: number): string {
  if (status >= 300 && status < 400) {
    return 'border-amber-800 bg-amber-950/60 text-amber-300';
  }
  if (status >= 200 && status < 300) {
    return 'border-emerald-800 bg-emerald-950/60 text-emerald-400';
  }
  if (status >= 400) {
    return 'border-red-800 bg-red-950/60 text-red-400';
  }
  return 'border-gray-700 bg-gray-800 text-gray-300';
}

export function UrlTraceNode({
  id,
  data,
  selected,
}: NodeProps<UrlTraceNodeData>) {
  const updateUrlTraceNodeData = useCanvasStore(
    (s) => s.updateUrlTraceNodeData,
  );
  const runUrlTraceForNode = useCanvasStore((s) => s.runUrlTraceForNode);
  const analyzeUrlContextForNode = useCanvasStore(
    (s) => s.analyzeUrlContextForNode,
  );
  const isTracing = useCanvasStore((s) => Boolean(s.tracingUrlIds[id]));
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingUrlContextIds[id]),
  );

  const [traceError, setTraceError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const result = data.lastResult;
  const trackingEntries = result ? Object.entries(result.trackingParams) : [];

  const handleTrace = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isTracing) return;
    setTraceError(null);
    setAiError(null);
    const res = await runUrlTraceForNode(id);
    if (!res.ok && res.error) {
      setTraceError(res.error);
    }
  };

  const handleAnalyzeContext = async () => {
    if (isAnalyzing || !result) return;
    setAiError(null);
    const res = await analyzeUrlContextForNode(id);
    if (!res.ok && res.error) {
      setAiError(res.error);
    }
  };

  return (
    <div
      data-testid={`url-trace-node-${id}`}
      className={`w-[360px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Target Handle */}
      <Handle
        id={HANDLE_IDS.URL_TRACE_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Source Handle */}
      <Handle
        id={HANDLE_IDS.URL_TRACE_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <Route
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) =>
            updateUrlTraceNodeData(id, { title: e.target.value })
          }
          aria-label="URL Tracer node title"
          placeholder="URL Tracer"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          TRACE
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        <form onSubmit={handleTrace} className="space-y-2">
          <input
            type="text"
            data-testid={`url-trace-input-${id}`}
            value={data.urlInput}
            onChange={(e) => {
              setTraceError(null);
              updateUrlTraceNodeData(id, { urlInput: e.target.value });
            }}
            placeholder="https://bit.ly/... or suspicious link"
            aria-label="URL to trace redirects"
            className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
          />

          <button
            type="submit"
            disabled={isTracing || !data.urlInput.trim()}
            data-testid={`url-trace-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isTracing ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Tracing Redirects...</span>
              </>
            ) : (
              <>
                <Route className="h-3.5 w-3.5 text-gray-300" />
                <span>Trace Redirects</span>
              </>
            )}
          </button>
        </form>

        <IntelProvenanceBadge metadata={data.metadata} />

        {traceError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {traceError}
          </div>
        )}

        {/* Trace Results */}
        {result && (
          <div className="space-y-2.5">
            {result.errorNote && (
              <div className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[10px] text-amber-300">
                {result.errorNote}
              </div>
            )}

            {/* Redirect Chain Timeline */}
            <div className="space-y-1">
              <div className="flex items-center justify-between text-[11px] text-gray-400">
                <span className="font-medium text-gray-300">
                  Redirect Chain
                </span>
                <span className="font-mono text-[10px] tabular-nums text-gray-500">
                  {result.hops.length}{' '}
                  {result.hops.length === 1 ? 'hop' : 'hops'}
                </span>
              </div>

              <ol
                data-testid={`url-trace-hops-${id}`}
                className="nodrag nowheel max-h-44 overflow-y-auto rounded-md border border-gray-800 bg-gray-950 px-3 py-2"
              >
                {result.hops.map((hop, idx) => (
                  <li
                    key={`${hop.url}-${idx}`}
                    className={`relative border-l border-gray-700 pl-3 ${
                      idx === result.hops.length - 1 ? 'pb-0' : 'pb-2.5'
                    }`}
                  >
                    <span
                      className="absolute -left-[4.5px] top-1 h-2 w-2 rounded-full border border-gray-500 bg-gray-900"
                      aria-hidden="true"
                    />
                    <div className="flex items-center gap-1.5">
                      <span className="font-mono text-[10px] text-gray-500">
                        #{idx + 1}
                      </span>
                      <span
                        className={`rounded border px-1 py-0.5 font-mono text-[10px] font-medium leading-none tabular-nums ${statusCodeClass(hop.statusCode)}`}
                      >
                        {hop.statusCode}
                      </span>
                    </div>
                    <div
                      title={hop.url}
                      className="mt-1 break-all font-mono text-[10px] leading-snug text-gray-300"
                    >
                      {hop.url}
                    </div>
                  </li>
                ))}
              </ol>
            </div>

            {/* Final Destination */}
            <div
              data-testid={`url-trace-final-${id}`}
              className="space-y-1 rounded-md border border-gray-600 bg-gray-950 px-2.5 py-2"
            >
              <div className="text-[10px] font-medium uppercase tracking-wide text-gray-400">
                Final Destination
              </div>
              <a
                href={result.finalUrl}
                target="_blank"
                rel="noopener noreferrer"
                title={result.finalUrl}
                className="nodrag inline-flex max-w-full items-start gap-1 break-all font-mono text-[11px] font-medium text-gray-100 underline-offset-2 hover:underline"
              >
                <span>{result.finalUrl}</span>
                <ExternalLink className="mt-0.5 h-3 w-3 shrink-0 text-gray-400" />
              </a>
            </div>

            {/* Tracking Parameters */}
            <div className="space-y-1">
              <div className="flex items-center justify-between text-[11px] text-gray-400">
                <span className="font-medium text-gray-300">
                  Tracking Parameters
                </span>
                <span className="font-mono text-[10px] tabular-nums text-gray-500">
                  {trackingEntries.length}
                </span>
              </div>

              {trackingEntries.length > 0 ? (
                <div
                  data-testid={`url-trace-params-${id}`}
                  className="nodrag nowheel max-h-32 divide-y divide-gray-800 overflow-y-auto rounded-md border border-gray-800 bg-gray-950 font-mono text-[10px]"
                >
                  {trackingEntries.map(([key, value]) => (
                    <div
                      key={key}
                      className="grid grid-cols-[100px_1fr] items-baseline gap-2 px-2.5 py-1.5"
                    >
                      <span className="truncate font-medium text-gray-400">
                        {key}
                      </span>
                      <span className="min-w-0 break-all text-gray-200">
                        {value}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <div
                  data-testid={`url-trace-params-empty-${id}`}
                  className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-1.5 text-[11px] text-gray-500"
                >
                  No tracking parameters detected.
                </div>
              )}
            </div>
          </div>
        )}

        {/* LLM Synthesis: Link OPSEC Analysis */}
        {result && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzeContext}
              disabled={isAnalyzing}
              data-testid={`url-trace-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing link context...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Link Context</span>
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
                data-testid={`url-trace-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Link OPSEC Analysis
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
