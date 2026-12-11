import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import { FileSearch, Loader2, Search, Sparkles } from 'lucide-react';
import type { WhoisNodeData } from '../../types/osint';
import {
  formatDomainAge,
  formatRdapDate,
  isNewlyRegisteredDomain,
} from '../../utils/whoisIntel';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

export function WhoisNode({ id, data, selected }: NodeProps<WhoisNodeData>) {
  const updateWhoisNodeData = useCanvasStore((s) => s.updateWhoisNodeData);
  const runWhoisLookupForNode = useCanvasStore((s) => s.runWhoisLookupForNode);
  const analyzeWhoisRegistrationForNode = useCanvasStore(
    (s) => s.analyzeWhoisRegistrationForNode,
  );
  const isLookingUp = useCanvasStore((s) => Boolean(s.lookingUpWhoisIds[id]));
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingWhoisRiskIds[id]),
  );

  const [lookupError, setLookupError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const result = data.lastResult;
  const domainAge = result ? formatDomainAge(result.creationDate) : null;
  const isNewDomain = result
    ? isNewlyRegisteredDomain(result.creationDate)
    : false;
  const registrantDisplay = result
    ? result.isPrivacyProtected || !result.registrantOrg
      ? 'REDACTED'
      : result.registrantOrg
    : null;

  const handleLookup = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isLookingUp) return;
    setLookupError(null);
    setAiError(null);
    const res = await runWhoisLookupForNode(id);
    if (!res.ok && res.error) {
      setLookupError(res.error);
    }
  };

  const handleAnalyzeRisk = async () => {
    if (isAnalyzing || !result) return;
    setAiError(null);
    const res = await analyzeWhoisRegistrationForNode(id);
    if (!res.ok && res.error) {
      setAiError(res.error);
    }
  };

  return (
    <div
      data-testid={`whois-node-${id}`}
      className={`w-[350px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Target Handle */}
      <Handle
        id={HANDLE_IDS.WHOIS_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Source Handle */}
      <Handle
        id={HANDLE_IDS.WHOIS_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <FileSearch
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateWhoisNodeData(id, { title: e.target.value })}
          aria-label="WHOIS / RDAP node title"
          placeholder="WHOIS / RDAP"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          RDAP
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        <form onSubmit={handleLookup} className="space-y-2">
          <input
            type="text"
            data-testid={`whois-domain-input-${id}`}
            value={data.domainInput}
            onChange={(e) => {
              setLookupError(null);
              updateWhoisNodeData(id, { domainInput: e.target.value });
            }}
            placeholder="example.com"
            aria-label="Domain for RDAP lookup"
            className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
          />

          <button
            type="submit"
            disabled={isLookingUp || !data.domainInput.trim()}
            data-testid={`whois-lookup-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isLookingUp ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Querying RDAP...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Lookup Registration</span>
              </>
            )}
          </button>
        </form>

        {lookupError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {lookupError}
          </div>
        )}

        {/* Key-Value Registration Grid */}
        {result && (
          <div
            data-testid={`whois-grid-${id}`}
            className="divide-y divide-gray-800 rounded-md border border-gray-800 bg-gray-950 text-[11px]"
          >
            <div className="grid grid-cols-[96px_1fr] items-baseline gap-2 px-2.5 py-1.5">
              <span className="font-medium text-gray-400">Registrar</span>
              <span className="min-w-0 break-words font-mono text-gray-100">
                {result.registrar ?? 'Unknown'}
              </span>
            </div>

            <div className="grid grid-cols-[96px_1fr] items-baseline gap-2 px-2.5 py-1.5">
              <span className="font-medium text-gray-400">Created</span>
              <div className="min-w-0 space-y-0.5">
                <div className="flex flex-wrap items-center gap-1.5 font-mono text-gray-100">
                  <span>{formatRdapDate(result.creationDate)}</span>
                  {isNewDomain && (
                    <span className="rounded border border-gray-700 bg-gray-900 px-1 py-0.5 text-[9px] font-medium uppercase text-red-400">
                      &lt;6m
                    </span>
                  )}
                </div>
                {domainAge && (
                  <div className="text-[10px] text-gray-400">{domainAge}</div>
                )}
              </div>
            </div>

            <div className="grid grid-cols-[96px_1fr] items-baseline gap-2 px-2.5 py-1.5">
              <span className="font-medium text-gray-400">Expires</span>
              <span className="font-mono text-gray-200">
                {formatRdapDate(result.expirationDate)}
              </span>
            </div>

            <div className="grid grid-cols-[96px_1fr] items-baseline gap-2 px-2.5 py-1.5">
              <span className="font-medium text-gray-400">Last Changed</span>
              <span className="font-mono text-gray-200">
                {formatRdapDate(result.lastChangedDate)}
              </span>
            </div>

            <div className="grid grid-cols-[96px_1fr] items-baseline gap-2 px-2.5 py-1.5">
              <span className="font-medium text-gray-400">Registrant</span>
              <span
                className={`min-w-0 break-words font-mono ${
                  registrantDisplay === 'REDACTED'
                    ? 'text-gray-400'
                    : 'text-gray-100'
                }`}
              >
                {registrantDisplay}
              </span>
            </div>
          </div>
        )}

        {/* LLM Synthesis: Registration Risk Analysis */}
        {result && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzeRisk}
              disabled={isAnalyzing}
              data-testid={`whois-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing registration...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Registration</span>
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
                data-testid={`whois-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Registration Risk Analysis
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
