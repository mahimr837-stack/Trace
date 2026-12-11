import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  AlertOctagon,
  ExternalLink,
  Loader2,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import type { UrlhausNodeData } from '../../types/osint';
import type { UrlhausQueryType } from '../../utils/urlhausIntel';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

export function UrlhausNode({
  id,
  data,
  selected,
}: NodeProps<UrlhausNodeData>) {
  const updateUrlhausNodeData = useCanvasStore((s) => s.updateUrlhausNodeData);
  const runUrlhausIntelForNode = useCanvasStore(
    (s) => s.runUrlhausIntelForNode,
  );
  const analyzeUrlhausThreatForNode = useCanvasStore(
    (s) => s.analyzeUrlhausThreatForNode,
  );
  const isChecking = useCanvasStore((s) => Boolean(s.checkingUrlhausIds[id]));
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingUrlhausThreatIds[id]),
  );

  const [checkError, setCheckError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const result = data.lastResult;
  const isMalwareFound = Boolean(result && result.queryStatus === 'ok');

  const handleCheck = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isChecking) return;
    setCheckError(null);
    setAiError(null);
    const res = await runUrlhausIntelForNode(id);
    if (!res.ok && res.error) {
      setCheckError(res.error);
    }
  };

  const handleAnalyzeThreat = async () => {
    if (isAnalyzing || !result) return;
    setAiError(null);
    const res = await analyzeUrlhausThreatForNode(id);
    if (!res.ok && res.error) {
      setAiError(res.error);
    }
  };

  return (
    <div
      data-testid={`urlhaus-node-${id}`}
      className={`w-[350px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Target Handle */}
      <Handle
        id={HANDLE_IDS.URLHAUS_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Source Handle */}
      <Handle
        id={HANDLE_IDS.URLHAUS_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <AlertOctagon
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateUrlhausNodeData(id, { title: e.target.value })}
          aria-label="URLhaus node title"
          placeholder="URLhaus Malware Intel"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          URLhaus
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        <form onSubmit={handleCheck} className="space-y-2">
          <div className="flex items-center gap-1.5">
            <select
              aria-label="URLhaus query type"
              data-testid={`urlhaus-type-select-${id}`}
              value={data.queryType}
              onChange={(e) => {
                setCheckError(null);
                updateUrlhausNodeData(id, {
                  queryType: e.target.value as UrlhausQueryType,
                });
              }}
              className="nodrag rounded-md border border-gray-700 bg-gray-950 px-2 py-1.5 text-[11px] font-medium text-gray-200 focus:border-gray-500 focus:outline-none"
            >
              <option value="url">URL</option>
              <option value="host">Host</option>
            </select>

            <input
              type="text"
              data-testid={`urlhaus-query-input-${id}`}
              value={data.queryInput}
              onChange={(e) => {
                setCheckError(null);
                updateUrlhausNodeData(id, { queryInput: e.target.value });
              }}
              placeholder={
                data.queryType === 'url'
                  ? 'http://example.com/payload.exe'
                  : 'example.com or 192.0.2.1'
              }
              aria-label="URL or Host indicator"
              className="nodrag min-w-0 flex-1 rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={isChecking || !data.queryInput.trim()}
            data-testid={`urlhaus-check-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isChecking ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Checking URLhaus...</span>
              </>
            ) : (
              <>
                <ShieldAlert className="h-3.5 w-3.5 text-gray-300" />
                <span>Check URLhaus</span>
              </>
            )}
          </button>
        </form>

        {checkError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {checkError}
          </div>
        )}

        {/* Results */}
        {result && (
          <div className="space-y-2.5">
            {/* Status Banner */}
            <div
              data-testid={`urlhaus-status-${id}`}
              className="space-y-1.5 rounded-md border border-gray-800 bg-gray-950 p-2.5"
            >
              {isMalwareFound ? (
                <div className="rounded border border-red-700 bg-red-950/75 px-3 py-2 text-center text-xs font-bold uppercase tracking-wider text-red-400">
                  MALWARE DISTRIBUTION
                </div>
              ) : (
                <div className="rounded border border-emerald-800 bg-emerald-950/60 px-3 py-1.5 text-center text-[11px] font-semibold uppercase tracking-wide text-emerald-400">
                  CLEAN / UNKNOWN
                </div>
              )}

              {!isMalwareFound && (
                <p className="text-[11px] text-gray-400">
                  No URLhaus malware distribution records found for{' '}
                  <span className="font-mono text-gray-300">{result.query}</span>
                  .
                </p>
              )}
            </div>

            {/* Threat Details */}
            {isMalwareFound && (
              <div className="space-y-2 rounded-md border border-gray-800 bg-gray-950 p-2.5">
                <div className="grid grid-cols-2 gap-x-3 gap-y-1.5 text-[11px]">
                  <div>
                    <div className="text-[10px] uppercase tracking-wide text-gray-500">
                      Threat Type
                    </div>
                    <div className="truncate font-mono text-gray-200">
                      {result.threat || 'Unknown'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase tracking-wide text-gray-500">
                      Payload Status
                    </div>
                    <div className="flex items-center gap-1.5">
                      <span
                        className={`rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                          result.status === 'online'
                            ? 'border-red-800 bg-red-950/60 text-red-400'
                            : 'border-gray-700 bg-gray-900 text-gray-400'
                        }`}
                      >
                        {result.status}
                      </span>
                      <span className="font-mono text-[10px] tabular-nums text-gray-400">
                        {result.urlCount} {result.urlCount === 1 ? 'URL' : 'URLs'}
                      </span>
                    </div>
                  </div>
                  <div className="col-span-2">
                    <div className="text-[10px] uppercase tracking-wide text-gray-500">
                      Date Added
                    </div>
                    <div className="font-mono text-gray-300">
                      {result.dateAdded || 'Unknown'}
                    </div>
                  </div>
                </div>

                {/* Malware Family Tags */}
                <div className="space-y-1 border-t border-gray-800 pt-2">
                  <div className="text-[10px] uppercase tracking-wide text-gray-500">
                    Malware Family Tags
                  </div>
                  {result.tags.length > 0 ? (
                    <div
                      data-testid={`urlhaus-tags-${id}`}
                      className="flex flex-wrap gap-1"
                    >
                      {result.tags.map((tag) => (
                        <span
                          key={tag}
                          className="rounded border border-red-800 bg-red-950/60 px-1.5 py-0.5 font-mono text-[10px] leading-none text-red-400"
                        >
                          {tag}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <div className="text-[11px] text-gray-500">
                      No family tags reported
                    </div>
                  )}
                </div>

                {/* Flagged URLs List (when host has entries) */}
                {result.entries.length > 0 && result.type === 'host' && (
                  <div className="space-y-1 border-t border-gray-800 pt-2">
                    <div className="text-[10px] uppercase tracking-wide text-gray-500">
                      Flagged URLs ({result.entries.length} shown)
                    </div>
                    <ul className="nodrag nowheel max-h-32 divide-y divide-gray-800 overflow-y-auto rounded border border-gray-800 bg-gray-900">
                      {result.entries.map((entry, idx) => (
                        <li
                          key={`${entry.id ?? entry.url}-${idx}`}
                          className="space-y-0.5 px-2 py-1.5 text-[10px]"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span
                              className={`font-mono uppercase ${
                                entry.status === 'online'
                                  ? 'text-red-400'
                                  : 'text-gray-500'
                              }`}
                            >
                              {entry.status}
                            </span>
                            {entry.dateAdded && (
                              <span className="truncate font-mono text-gray-500">
                                {entry.dateAdded}
                              </span>
                            )}
                          </div>
                          <div className="break-all font-mono text-gray-300">
                            {entry.url}
                          </div>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {result.urlhausReference && (
                  <a
                    href={result.urlhausReference}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="nodrag inline-flex items-center gap-1 text-[10px] font-medium text-gray-400 transition-colors hover:text-gray-200"
                  >
                    <span>View URLhaus Entry</span>
                    <ExternalLink className="h-3 w-3" />
                  </a>
                )}
              </div>
            )}
          </div>
        )}

        {/* LLM Synthesis: Threat Analysis */}
        {result && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzeThreat}
              disabled={isAnalyzing}
              data-testid={`urlhaus-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing threat...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Threat</span>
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
                data-testid={`urlhaus-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Malware Threat Analysis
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
