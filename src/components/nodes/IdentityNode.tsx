import { useMemo, useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  ExternalLink,
  Fingerprint,
  Loader2,
  Search,
  Sparkles,
} from 'lucide-react';
import type { IdentityNodeData } from '../../types/osint';
import type { IdentityQueryType } from '../../utils/identitySearch';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';
import { IntelProvenanceBadge } from './IntelProvenanceBadge';

export function IdentityNode({ id, data, selected }: NodeProps<IdentityNodeData>) {
  const updateIdentityNodeData = useCanvasStore(
    (state) => state.updateIdentityNodeData,
  );
  const runIdentitySearchForNode = useCanvasStore(
    (state) => state.runIdentitySearchForNode,
  );
  const analyzeIdentityFootprintForNode = useCanvasStore(
    (state) => state.analyzeIdentityFootprintForNode,
  );
  const isEnumerating = useCanvasStore((state) =>
    Boolean(state.enumeratingIdentityIds[id]),
  );
  const isAnalyzing = useCanvasStore((state) =>
    Boolean(state.analyzingIdentityFootprintIds[id]),
  );

  const [enumError, setEnumError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const foundCount = useMemo(
    () => data.results.filter((item) => item.status === 'found').length,
    [data.results],
  );

  const handleTypeChange = (nextType: IdentityQueryType) => {
    setEnumError(null);
    updateIdentityNodeData(id, { queryType: nextType });
  };

  const handleRunEnumeration = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isEnumerating) return;
    setEnumError(null);
    setAiError(null);
    const res = await runIdentitySearchForNode(id);
    if (!res.ok && res.error) {
      setEnumError(res.error);
    }
  };

  const handleAnalyzeFootprint = async () => {
    if (isAnalyzing || foundCount === 0) return;
    setAiError(null);
    const res = await analyzeIdentityFootprintForNode(id);
    if (!res.ok && res.error) {
      setAiError(res.error);
    }
  };

  return (
    <div
      data-testid={`identity-node-${id}`}
      className={`w-80 rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Target Handle */}
      <Handle
        id={HANDLE_IDS.IDENTITY_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Source Handle */}
      <Handle
        id={HANDLE_IDS.IDENTITY_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <Fingerprint
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateIdentityNodeData(id, { title: e.target.value })}
          aria-label="Identity node title"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
          placeholder="Identity Resolution"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          OSINT
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        {/* Query Form */}
        <form onSubmit={handleRunEnumeration} className="space-y-2">
          <div className="flex items-center gap-1.5">
            <select
              aria-label="Identity query type"
              data-testid={`identity-type-select-${id}`}
              value={data.queryType}
              onChange={(e) =>
                handleTypeChange(e.target.value as IdentityQueryType)
              }
              className="nodrag rounded-md border border-gray-700 bg-gray-950 px-2 py-1.5 text-[11px] font-medium text-gray-200 focus:border-gray-500 focus:outline-none"
            >
              <option value="username">Username</option>
              <option value="email">Email</option>
            </select>

            <input
              type="text"
              data-testid={`identity-query-input-${id}`}
              value={data.query}
              onChange={(e) => {
                setEnumError(null);
                updateIdentityNodeData(id, { query: e.target.value });
              }}
              placeholder={
                data.queryType === 'email'
                  ? 'target@example.com'
                  : 'username or @handle'
              }
              aria-label="Target username or email"
              className="nodrag min-w-0 flex-1 rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={isEnumerating || !data.query.trim()}
            data-testid={`identity-run-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isEnumerating ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Enumerating platforms...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Run Enumeration</span>
              </>
            )}
          </button>
        </form>

        <IntelProvenanceBadge metadata={data.metadata} />

        {enumError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {enumError}
          </div>
        )}

        {/* Enumeration Results List */}
        {data.results.length > 0 && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[11px] text-gray-400">
              <span className="truncate font-medium text-gray-300">
                Results{data.lastCheckedQuery ? ` · ${data.lastCheckedQuery}` : ''}
              </span>
              <span className="shrink-0 tabular-nums text-gray-400">
                {foundCount} / {data.results.length} found
              </span>
            </div>

            <ul
              data-testid={`identity-results-list-${id}`}
              className="nodrag nowheel max-h-52 divide-y divide-gray-800 overflow-y-auto rounded-md border border-gray-800 bg-gray-950"
            >
              {data.results.map((item) => {
                const isFound = item.status === 'found';
                return (
                  <li
                    key={`${item.platform}-${item.url}`}
                    className="flex items-center justify-between gap-2 px-2.5 py-1.5 text-xs"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <span
                        className={`h-2 w-2 shrink-0 rounded-full ${
                          isFound ? 'bg-emerald-600' : 'bg-gray-600'
                        }`}
                        aria-label={isFound ? 'Found' : 'Not found'}
                      />
                      <span
                        className={`truncate ${
                          isFound ? 'font-medium text-gray-100' : 'text-gray-500'
                        }`}
                      >
                        {item.platform}
                      </span>
                    </div>

                    {isFound ? (
                      <a
                        href={item.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex shrink-0 items-center gap-1 text-[11px] text-gray-300 underline-offset-2 transition-colors hover:text-gray-100 hover:underline"
                      >
                        <span>Profile</span>
                        <ExternalLink className="h-3 w-3" aria-hidden="true" />
                      </a>
                    ) : (
                      <span className="shrink-0 text-[10px] text-gray-600">
                        Not found
                      </span>
                    )}
                  </li>
                );
              })}
            </ul>
          </div>
        )}

        {/* LLM Synthesis: Footprint Analysis */}
        {data.results.length > 0 && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzeFootprint}
              disabled={isAnalyzing || foundCount === 0}
              data-testid={`identity-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing footprint...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Footprint</span>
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
                data-testid={`identity-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Footprint Analysis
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
