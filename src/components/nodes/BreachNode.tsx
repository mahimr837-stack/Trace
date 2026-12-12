import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import { Loader2, Search, ShieldAlert, Sparkles } from 'lucide-react';
import type { BreachNodeData } from '../../types/osint';
import type { BreachQueryType } from '../../utils/breachIntel';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';
import { IntelProvenanceBadge } from './IntelProvenanceBadge';

function formatRecords(records: number | null): string | null {
  if (records === null) return null;
  if (records >= 1_000_000) return `${(records / 1_000_000).toFixed(1)}M records`;
  if (records >= 1_000) return `${Math.round(records / 1_000)}K records`;
  return `${records} records`;
}

export function BreachNode({ id, data, selected }: NodeProps<BreachNodeData>) {
  const updateBreachNodeData = useCanvasStore((s) => s.updateBreachNodeData);
  const runBreachCheckForNode = useCanvasStore((s) => s.runBreachCheckForNode);
  const analyzeBreachExposureForNode = useCanvasStore(
    (s) => s.analyzeBreachExposureForNode,
  );
  const isChecking = useCanvasStore((s) => Boolean(s.checkingBreachIds[id]));
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingBreachExposureIds[id]),
  );

  const [checkError, setCheckError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const breachCount = data.breaches.length;

  const handleCheck = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isChecking) return;
    setCheckError(null);
    setAiError(null);
    const res = await runBreachCheckForNode(id);
    if (!res.ok && res.error) setCheckError(res.error);
  };

  const handleAnalyze = async () => {
    if (isAnalyzing || breachCount === 0) return;
    setAiError(null);
    const res = await analyzeBreachExposureForNode(id);
    if (!res.ok && res.error) setAiError(res.error);
  };

  return (
    <div
      data-testid={`breach-node-${id}`}
      className={`w-[340px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      <Handle
        id={HANDLE_IDS.BREACH_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />
      <Handle
        id={HANDLE_IDS.BREACH_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-gray-400" aria-hidden="true" />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateBreachNodeData(id, { title: e.target.value })}
          aria-label="Breach node title"
          placeholder="Breach Intel"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          Breach
        </span>
      </div>

      <div className="space-y-3 p-3">
        {/* Query form */}
        <form onSubmit={handleCheck} className="space-y-2">
          <div className="flex items-center gap-1.5">
            <select
              aria-label="Breach query type"
              data-testid={`breach-type-select-${id}`}
              value={data.queryType}
              onChange={(e) => {
                setCheckError(null);
                updateBreachNodeData(id, {
                  queryType: e.target.value as BreachQueryType,
                });
              }}
              className="nodrag rounded-md border border-gray-700 bg-gray-950 px-2 py-1.5 text-[11px] font-medium text-gray-200 focus:border-gray-500 focus:outline-none"
            >
              <option value="email">Email</option>
              <option value="username">Username</option>
            </select>
            <input
              type="text"
              data-testid={`breach-query-input-${id}`}
              value={data.query}
              onChange={(e) => {
                setCheckError(null);
                updateBreachNodeData(id, { query: e.target.value });
              }}
              placeholder={
                data.queryType === 'email' ? 'target@example.com' : 'username'
              }
              aria-label="Target email or username"
              className="nodrag min-w-0 flex-1 rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
            />
          </div>

          {data.queryType === 'username' && (
            <p className="text-[10px] leading-snug text-gray-500">
              Free keyless breach APIs only index email addresses.
            </p>
          )}

          <button
            type="submit"
            disabled={isChecking || !data.query.trim()}
            data-testid={`breach-check-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isChecking ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Checking breaches...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Check Breaches</span>
              </>
            )}
          </button>
        </form>

        <IntelProvenanceBadge metadata={data.metadata} />

        {checkError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {checkError}
          </div>
        )}

        {/* No breaches found */}
        {data.hasChecked && !checkError && breachCount === 0 && (
          <div
            data-testid={`breach-empty-${id}`}
            className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2 text-[11px] text-gray-400"
          >
            No known breaches found for{' '}
            <span className="font-mono text-gray-300">{data.lastCheckedQuery}</span>.
          </div>
        )}

        {/* Breach list */}
        {breachCount > 0 && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[11px] text-gray-400">
              <span className="truncate font-medium text-gray-300">
                Exposures{data.lastCheckedQuery ? ` · ${data.lastCheckedQuery}` : ''}
              </span>
              <span className="shrink-0 tabular-nums">
                {breachCount} {breachCount === 1 ? 'breach' : 'breaches'}
              </span>
            </div>

            <ul
              data-testid={`breach-results-list-${id}`}
              className="nodrag nowheel max-h-64 divide-y divide-gray-800 overflow-y-auto rounded-md border border-gray-800 bg-gray-950"
            >
              {data.breaches.map((b) => {
                const recordsLabel = formatRecords(b.records);
                return (
                  <li key={b.breach_id} className="space-y-1.5 px-2.5 py-2">
                    <div className="flex items-baseline justify-between gap-2">
                      <span
                        className="truncate text-xs font-medium text-gray-100"
                        title={b.domain ?? b.breach_id}
                      >
                        {b.breach_id}
                      </span>
                      <span className="shrink-0 font-mono text-[10px] tabular-nums text-gray-400">
                        {b.breach_date ?? 'Unknown date'}
                      </span>
                    </div>

                    {(b.industry || recordsLabel || b.password_risk === 'plaintext') && (
                      <p className="text-[10px] text-gray-500">
                        {[
                          b.industry,
                          recordsLabel,
                          b.password_risk === 'plaintext' ? 'plaintext passwords' : null,
                        ]
                          .filter(Boolean)
                          .join(' · ')}
                      </p>
                    )}

                    {b.data_classes.length > 0 ? (
                      <div className="flex flex-wrap gap-1">
                        {b.data_classes.map((dc) => (
                          <span
                            key={dc}
                            className="rounded border border-gray-700 bg-gray-800 px-1.5 py-0.5 text-[10px] leading-none text-gray-300"
                          >
                            {dc}
                          </span>
                        ))}
                      </div>
                    ) : (
                      <p className="text-[10px] text-gray-600">
                        Exposed data classes unavailable
                      </p>
                    )}
                  </li>
                );
              })}
            </ul>
          </div>
        )}

        {/* LLM synthesis */}
        {breachCount > 0 && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyze}
              disabled={isAnalyzing}
              data-testid={`breach-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing exposure...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Exposure</span>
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
                data-testid={`breach-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Exposure Analysis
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
