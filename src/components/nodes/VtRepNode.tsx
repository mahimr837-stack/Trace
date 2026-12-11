import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import { ExternalLink, Loader2, Shield, Sparkles } from 'lucide-react';
import type { VtRepNodeData } from '../../types/osint';
import {
  formatVtResolutionLine,
  formatVtStatsSummary,
  type VtTargetType,
} from '../../utils/vtReputation';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

export function VtRepNode({ id, data, selected }: NodeProps<VtRepNodeData>) {
  const updateVtRepNodeData = useCanvasStore((s) => s.updateVtRepNodeData);
  const runVtRepForNode = useCanvasStore((s) => s.runVtRepForNode);
  const analyzeVtHistoryForNode = useCanvasStore(
    (s) => s.analyzeVtHistoryForNode,
  );
  const isChecking = useCanvasStore((s) => Boolean(s.checkingVtRepIds[id]));
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingVtHistoryIds[id]),
  );

  const [checkError, setCheckError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const result = data.lastResult;

  const handleCheck = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isChecking) return;
    setCheckError(null);
    setAiError(null);
    const res = await runVtRepForNode(id);
    if (!res.ok && res.error) {
      setCheckError(res.error);
    }
  };

  const handleAnalyzeHistory = async () => {
    if (isAnalyzing || !result) return;
    setAiError(null);
    const res = await analyzeVtHistoryForNode(id);
    if (!res.ok && res.error) {
      setAiError(res.error);
    }
  };

  const reputationTone = !result
    ? 'text-gray-300 border-gray-700 bg-gray-900'
    : result.reputation < 0
      ? 'text-red-400 border-red-800 bg-red-950/60'
      : result.reputation > 0
        ? 'text-emerald-400 border-emerald-800 bg-emerald-950/60'
        : 'text-gray-300 border-gray-700 bg-gray-900';

  return (
    <div
      data-testid={`vt-rep-node-${id}`}
      className={`w-[350px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Target Handle */}
      <Handle
        id={HANDLE_IDS.VT_REP_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Source Handle */}
      <Handle
        id={HANDLE_IDS.VT_REP_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <Shield
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateVtRepNodeData(id, { title: e.target.value })}
          aria-label="VirusTotal Reputation node title"
          placeholder="VirusTotal pDNS & Rep"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          VT v3
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        <form onSubmit={handleCheck} className="space-y-2">
          <div className="flex items-center gap-1.5">
            <select
              aria-label="VirusTotal target type"
              data-testid={`vt-type-select-${id}`}
              value={data.targetType}
              onChange={(e) => {
                setCheckError(null);
                updateVtRepNodeData(id, {
                  targetType: e.target.value as VtTargetType,
                });
              }}
              className="nodrag rounded-md border border-gray-700 bg-gray-950 px-2 py-1.5 text-[11px] font-medium text-gray-200 focus:border-gray-500 focus:outline-none"
            >
              <option value="domain">Domain</option>
              <option value="ip">IP</option>
            </select>

            <input
              type="text"
              data-testid={`vt-target-input-${id}`}
              value={data.targetInput}
              onChange={(e) => {
                setCheckError(null);
                updateVtRepNodeData(id, { targetInput: e.target.value });
              }}
              placeholder={
                data.targetType === 'domain' ? 'example.com' : '8.8.8.8'
              }
              aria-label="Domain or IP target"
              className="nodrag min-w-0 flex-1 rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={isChecking || !data.targetInput.trim()}
            data-testid={`vt-check-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isChecking ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Querying VirusTotal...</span>
              </>
            ) : (
              <>
                <Shield className="h-3.5 w-3.5 text-gray-300" />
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

        {/* Results */}
        {result && (
          <div className="space-y-2.5">
            {/* Reputation Score & AS Owner */}
            <div className="space-y-2 rounded-md border border-gray-800 bg-gray-950 p-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-medium text-gray-400">
                  Reputation Score
                </span>
                <span
                  data-testid={`vt-reputation-score-${id}`}
                  className={`rounded border px-2 py-0.5 font-mono text-xs font-semibold tabular-nums ${reputationTone}`}
                >
                  {result.reputation > 0
                    ? `+${result.reputation}`
                    : result.reputation}
                </span>
              </div>

              {result.asOwner && (
                <div className="flex items-center justify-between gap-2 border-t border-gray-800 pt-1.5 text-[11px]">
                  <span className="text-gray-500">AS Owner</span>
                  <span className="truncate font-mono text-gray-200">
                    {result.asOwner}
                    {result.asn ? ` (AS${result.asn})` : ''}
                  </span>
                </div>
              )}

              {/* Analysis Stats */}
              <div className="space-y-1.5 border-t border-gray-800 pt-2">
                <div className="flex items-center justify-between text-[10px] uppercase tracking-wide text-gray-500">
                  <span>Analysis Stats</span>
                  <span className="font-mono normal-case text-gray-400">
                    {result.lastAnalysisStats.undetected} undetected
                  </span>
                </div>
                <div
                  data-testid={`vt-stats-summary-${id}`}
                  className="font-mono text-[11px] text-gray-200"
                >
                  {formatVtStatsSummary(result.lastAnalysisStats)}
                </div>
                <div className="flex flex-wrap gap-1">
                  <span className="rounded border border-red-800 bg-red-950/60 px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-red-400">
                    {result.lastAnalysisStats.malicious} Malicious
                  </span>
                  <span className="rounded border border-amber-800 bg-amber-950/50 px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-amber-400">
                    {result.lastAnalysisStats.suspicious} Suspicious
                  </span>
                  <span className="rounded border border-emerald-800 bg-emerald-950/50 px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-emerald-400">
                    {result.lastAnalysisStats.harmless} Clean
                  </span>
                </div>
              </div>
            </div>

            {/* Passive DNS History */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[11px] text-gray-400">
                <span className="font-medium text-gray-300">
                  Passive DNS History
                </span>
                <span className="font-mono text-[10px] tabular-nums text-gray-500">
                  {result.resolutions.length} records
                </span>
              </div>

              {result.resolutions.length > 0 ? (
                <ul
                  data-testid={`vt-resolutions-list-${id}`}
                  className="nodrag nowheel max-h-44 divide-y divide-gray-800 overflow-y-auto rounded-md border border-gray-800 bg-gray-950"
                >
                  {result.resolutions.map((rec, idx) => (
                    <li
                      key={`${rec.ipAddress ?? rec.hostName ?? 'res'}-${rec.date ?? idx}-${idx}`}
                      className="px-2.5 py-1.5 font-mono text-[11px] leading-snug text-gray-200"
                    >
                      {formatVtResolutionLine(rec, result.type)}
                    </li>
                  ))}
                </ul>
              ) : (
                <div className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2 text-[11px] text-gray-400">
                  No passive DNS resolution records returned for{' '}
                  <span className="font-mono text-gray-300">
                    {result.target}
                  </span>
                  .
                </div>
              )}

              <a
                href={result.vtWebUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="nodrag inline-flex items-center gap-1 text-[10px] font-medium text-gray-400 transition-colors hover:text-gray-200"
              >
                <span>Open on VirusTotal</span>
                <ExternalLink className="h-3 w-3" />
              </a>
            </div>
          </div>
        )}

        {/* LLM Synthesis: Historical Infrastructure Analysis */}
        {result && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzeHistory}
              disabled={isAnalyzing}
              data-testid={`vt-analyze-btn-${id}`}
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
                data-testid={`vt-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Historical Infrastructure Analysis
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
