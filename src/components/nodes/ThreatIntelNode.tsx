import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import { Bug, Loader2, ShieldAlert, Sparkles } from 'lucide-react';
import type { ThreatIntelNodeData } from '../../types/osint';
import type { ThreatIndicatorType } from '../../utils/threatIntel';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

export function ThreatIntelNode({
  id,
  data,
  selected,
}: NodeProps<ThreatIntelNodeData>) {
  const updateThreatIntelNodeData = useCanvasStore(
    (s) => s.updateThreatIntelNodeData,
  );
  const runThreatIntelForNode = useCanvasStore((s) => s.runThreatIntelForNode);
  const analyzeThreatContextForNode = useCanvasStore(
    (s) => s.analyzeThreatContextForNode,
  );
  const isChecking = useCanvasStore((s) => Boolean(s.checkingThreatIntelIds[id]));
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingThreatContextIds[id]),
  );

  const [checkError, setCheckError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const result = data.lastResult;
  const isFlagged = Boolean(result && result.pulseCount > 0);

  const handleCheck = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isChecking) return;
    setCheckError(null);
    setAiError(null);
    const res = await runThreatIntelForNode(id);
    if (!res.ok && res.error) {
      setCheckError(res.error);
    }
  };

  const handleAnalyzeContext = async () => {
    if (isAnalyzing || !result) return;
    setAiError(null);
    const res = await analyzeThreatContextForNode(id);
    if (!res.ok && res.error) {
      setAiError(res.error);
    }
  };

  return (
    <div
      data-testid={`threat-intel-node-${id}`}
      className={`w-[350px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Target Handle */}
      <Handle
        id={HANDLE_IDS.THREAT_INTEL_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Source Handle */}
      <Handle
        id={HANDLE_IDS.THREAT_INTEL_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <Bug
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) =>
            updateThreatIntelNodeData(id, { title: e.target.value })
          }
          aria-label="Threat Intel node title"
          placeholder="Threat Intel"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          OTX
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        <form onSubmit={handleCheck} className="space-y-2">
          <div className="flex items-center gap-1.5">
            <select
              aria-label="Indicator type"
              data-testid={`threat-type-select-${id}`}
              value={data.indicatorType}
              onChange={(e) => {
                setCheckError(null);
                updateThreatIntelNodeData(id, {
                  indicatorType: e.target.value as ThreatIndicatorType,
                });
              }}
              className="nodrag rounded-md border border-gray-700 bg-gray-950 px-2 py-1.5 text-[11px] font-medium text-gray-200 focus:border-gray-500 focus:outline-none"
            >
              <option value="ip">IP</option>
              <option value="domain">Domain</option>
            </select>

            <input
              type="text"
              data-testid={`threat-indicator-input-${id}`}
              value={data.indicatorInput}
              onChange={(e) => {
                setCheckError(null);
                updateThreatIntelNodeData(id, {
                  indicatorInput: e.target.value,
                });
              }}
              placeholder={
                data.indicatorType === 'ip' ? '8.8.8.8' : 'example.com'
              }
              aria-label="IP or Domain indicator"
              className="nodrag min-w-0 flex-1 rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={isChecking || !data.indicatorInput.trim()}
            data-testid={`threat-check-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isChecking ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Checking OTX...</span>
              </>
            ) : (
              <>
                <ShieldAlert className="h-3.5 w-3.5 text-gray-300" />
                <span>Check Reputation</span>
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

        {/* Reputation Results */}
        {result && (
          <div className="space-y-2">
            {/* Status Row */}
            <div
              data-testid={`threat-status-${id}`}
              className="flex items-center justify-between gap-2 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2"
            >
              <div className="flex items-center gap-2">
                <span className="text-[11px] font-medium text-gray-400">
                  Status
                </span>
                {isFlagged ? (
                  <span className="rounded border border-red-800 bg-red-950/60 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-red-400">
                    MALICIOUS / FLAGGED
                  </span>
                ) : (
                  <span className="rounded border border-emerald-800 bg-emerald-950/60 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-emerald-400">
                    CLEAN
                  </span>
                )}
              </div>
              <span className="shrink-0 font-mono text-[10px] tabular-nums text-gray-400">
                {result.pulseCount}{' '}
                {result.pulseCount === 1 ? 'pulse' : 'pulses'}
              </span>
            </div>

            {/* Threat Reports List */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[11px] text-gray-400">
                <span className="font-medium text-gray-300">
                  Threat Reports
                </span>
                {result.pulses.length > 0 && (
                  <span className="tabular-nums text-[10px] text-gray-500">
                    Top {result.pulses.length}
                  </span>
                )}
              </div>

              {result.pulses.length > 0 ? (
                <ul
                  data-testid={`threat-pulses-list-${id}`}
                  className="nodrag nowheel max-h-56 divide-y divide-gray-800 overflow-y-auto rounded-md border border-gray-800 bg-gray-950"
                >
                  {result.pulses.map((pulse, idx) => {
                    const badges = [
                      ...pulse.malware_families,
                      ...pulse.tags.filter(
                        (tag) =>
                          !pulse.malware_families.some(
                            (mf) => mf.toLowerCase() === tag.toLowerCase(),
                          ),
                      ),
                    ];

                    return (
                      <li
                        key={`${pulse.name}-${idx}`}
                        className="space-y-1.5 px-2.5 py-2"
                      >
                        <div className="text-[11px] font-medium leading-snug text-gray-100">
                          {pulse.name}
                        </div>
                        {badges.length > 0 && (
                          <div className="flex flex-wrap gap-1">
                            {badges.map((badge, bIdx) => (
                              <span
                                key={`${badge}-${bIdx}`}
                                className="rounded border border-gray-700 bg-gray-800 px-1.5 py-0.5 font-mono text-[10px] leading-none text-gray-300"
                              >
                                {badge}
                              </span>
                            ))}
                          </div>
                        )}
                      </li>
                    );
                  })}
                </ul>
              ) : (
                <div
                  data-testid={`threat-empty-${id}`}
                  className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2 text-[11px] text-gray-400"
                >
                  No AlienVault OTX threat reports found for{' '}
                  <span className="font-mono text-gray-300">
                    {result.indicator}
                  </span>
                  .
                </div>
              )}
            </div>
          </div>
        )}

        {/* LLM Synthesis: Threat Context */}
        {result && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzeContext}
              disabled={isAnalyzing}
              data-testid={`threat-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing threat context...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Threat Context</span>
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
                data-testid={`threat-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Threat Context Analysis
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
