import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  AlertTriangle,
  Loader2,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import type { TakeoverNodeData } from '../../types/osint';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

export function TakeoverNode({
  id,
  data,
  selected,
}: NodeProps<TakeoverNodeData>) {
  const updateTakeoverNodeData = useCanvasStore(
    (s) => s.updateTakeoverNodeData,
  );
  const runTakeoverCheckForNode = useCanvasStore(
    (s) => s.runTakeoverCheckForNode,
  );
  const analyzeTakeoverImpactForNode = useCanvasStore(
    (s) => s.analyzeTakeoverImpactForNode,
  );
  const isChecking = useCanvasStore((s) => Boolean(s.checkingTakeoverIds[id]));
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingTakeoverImpactIds[id]),
  );

  const [checkError, setCheckError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const result = data.lastResult;

  const handleCheck = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isChecking) return;
    setCheckError(null);
    setAiError(null);
    const res = await runTakeoverCheckForNode(id);
    if (!res.ok && res.error) {
      setCheckError(res.error);
    }
  };

  const handleAnalyzeImpact = async () => {
    if (isAnalyzing || !result) return;
    setAiError(null);
    const res = await analyzeTakeoverImpactForNode(id);
    if (!res.ok && res.error) {
      setAiError(res.error);
    }
  };

  return (
    <div
      data-testid={`takeover-node-${id}`}
      className={`w-[350px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Target Handle */}
      <Handle
        id={HANDLE_IDS.TAKEOVER_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Source Handle */}
      <Handle
        id={HANDLE_IDS.TAKEOVER_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <AlertTriangle
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) =>
            updateTakeoverNodeData(id, { title: e.target.value })
          }
          aria-label="Subdomain Takeover node title"
          placeholder="Subdomain Takeover"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          CNAME
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        <form onSubmit={handleCheck} className="space-y-2">
          <input
            type="text"
            data-testid={`takeover-subdomain-input-${id}`}
            value={data.subdomainInput}
            onChange={(e) => {
              setCheckError(null);
              updateTakeoverNodeData(id, { subdomainInput: e.target.value });
            }}
            placeholder="docs.example.com"
            aria-label="Subdomain to check for dangling CNAME"
            className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
          />

          <button
            type="submit"
            disabled={isChecking || !data.subdomainInput.trim()}
            data-testid={`takeover-check-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isChecking ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Checking Takeover...</span>
              </>
            ) : (
              <>
                <AlertTriangle className="h-3.5 w-3.5 text-gray-300" />
                <span>Check Takeover</span>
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

        {/* Takeover Audit Result */}
        {result && (
          <div className="space-y-2.5">
            {/* Prominent Status Banner */}
            {result.isVulnerable ? (
              <div
                data-testid={`takeover-status-${id}`}
                className="flex flex-col items-center justify-center gap-0.5 rounded-md border border-red-600 bg-red-950/70 px-3 py-2.5 text-center animate-pulse"
              >
                <div className="inline-flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-red-400">
                  <AlertTriangle className="h-4 w-4 shrink-0" />
                  <span>VULNERABLE (DANGLING)</span>
                </div>
                <span className="text-[10px] text-red-300/80">
                  Unclaimed {result.provider ?? 'third-party'} CNAME fingerprint detected
                </span>
              </div>
            ) : (
              <div
                data-testid={`takeover-status-${id}`}
                className="flex flex-col items-center justify-center gap-0.5 rounded-md border border-emerald-700 bg-emerald-950/60 px-3 py-2.5 text-center"
              >
                <div className="inline-flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-emerald-400">
                  <ShieldCheck className="h-4 w-4 shrink-0" />
                  <span>SECURE</span>
                </div>
                <span className="text-[10px] text-emerald-300/80">
                  {result.statusMessage}
                </span>
              </div>
            )}

            {/* CNAME & Provider Key-Value Grid */}
            <div
              data-testid={`takeover-details-${id}`}
              className="divide-y divide-gray-800 rounded-md border border-gray-800 bg-gray-950 text-[11px]"
            >
              <div className="grid grid-cols-[80px_1fr] items-baseline gap-2 px-2.5 py-1.5">
                <span className="font-medium text-gray-400">CNAME</span>
                <span
                  className={`min-w-0 break-all font-mono ${
                    result.cname ? 'text-gray-100' : 'text-gray-500'
                  }`}
                >
                  {result.cname ?? 'None'}
                </span>
              </div>

              <div className="grid grid-cols-[80px_1fr] items-baseline gap-2 px-2.5 py-1.5">
                <span className="font-medium text-gray-400">Provider</span>
                <span
                  className={`min-w-0 break-words font-mono ${
                    result.provider ? 'text-gray-100' : 'text-gray-500'
                  }`}
                >
                  {result.provider ?? 'None'}
                </span>
              </div>
            </div>

            {/* Evidence Box */}
            <div className="space-y-1">
              <div className="flex items-center justify-between text-[10px] font-medium uppercase tracking-wide text-gray-400">
                <span>Evidence</span>
                {typeof result.httpStatus === 'number' && (
                  <span className="font-mono text-gray-500">
                    HTTP {result.httpStatus}
                  </span>
                )}
              </div>
              <pre
                data-testid={`takeover-evidence-${id}`}
                className="nodrag nowheel max-h-28 overflow-auto whitespace-pre-wrap break-words rounded-md border border-gray-800 bg-gray-950 p-2 font-mono text-[10px] leading-relaxed text-gray-300"
              >
                {result.evidence}
              </pre>
            </div>
          </div>
        )}

        {/* LLM Synthesis: Exploit Impact */}
        {result && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzeImpact}
              disabled={isAnalyzing}
              data-testid={`takeover-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing impact...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Impact</span>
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
                data-testid={`takeover-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Exploit Impact Analysis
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
