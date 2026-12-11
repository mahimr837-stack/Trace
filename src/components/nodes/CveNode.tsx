import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  ExternalLink,
  Loader2,
  Search,
  ShieldX,
  Sparkles,
} from 'lucide-react';
import type { CveNodeData } from '../../types/osint';
import type { CveSeverity } from '../../utils/cveSearch';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

function severityBadgeClass(severity: CveSeverity): string {
  switch (severity) {
    case 'CRITICAL':
      return 'border-red-700 bg-red-950/70 text-red-400';
    case 'HIGH':
      return 'border-orange-700 bg-orange-950/60 text-orange-400';
    case 'MEDIUM':
      return 'border-yellow-700 bg-yellow-950/60 text-yellow-300';
    case 'LOW':
    default:
      return 'border-gray-700 bg-gray-800 text-gray-300';
  }
}

export function CveNode({ id, data, selected }: NodeProps<CveNodeData>) {
  const updateCveNodeData = useCanvasStore((s) => s.updateCveNodeData);
  const runCveSearchForNode = useCanvasStore((s) => s.runCveSearchForNode);
  const analyzeCveRiskForNode = useCanvasStore((s) => s.analyzeCveRiskForNode);
  const isSearching = useCanvasStore((s) => Boolean(s.searchingCveIds[id]));
  const isAnalyzing = useCanvasStore((s) => Boolean(s.analyzingCveIds[id]));

  const [searchError, setSearchError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const resultCount = data.results.length;

  const handleSearch = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isSearching) return;
    setSearchError(null);
    setAiError(null);
    const res = await runCveSearchForNode(id);
    if (!res.ok && res.error) {
      setSearchError(res.error);
    }
  };

  const handleAnalyze = async () => {
    if (isAnalyzing || resultCount === 0) return;
    setAiError(null);
    const res = await analyzeCveRiskForNode(id);
    if (!res.ok && res.error) {
      setAiError(res.error);
    }
  };

  return (
    <div
      data-testid={`cve-node-${id}`}
      className={`w-[360px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Target Handle */}
      <Handle
        id={HANDLE_IDS.CVE_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Source Handle */}
      <Handle
        id={HANDLE_IDS.CVE_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <ShieldX
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateCveNodeData(id, { title: e.target.value })}
          aria-label="CVE Search node title"
          placeholder="CVE Search"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          NVD
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        <form onSubmit={handleSearch} className="space-y-2">
          <input
            type="text"
            data-testid={`cve-query-input-${id}`}
            value={data.queryInput}
            onChange={(e) => {
              setSearchError(null);
              updateCveNodeData(id, { queryInput: e.target.value });
            }}
            placeholder="Apache 2.4.49, OpenSSH 8.9..."
            aria-label="Software name and version for CVE search"
            className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
          />

          <button
            type="submit"
            disabled={isSearching || !data.queryInput.trim()}
            data-testid={`cve-search-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isSearching ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Searching NVD...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Search CVEs</span>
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

        {/* Empty Results */}
        {data.hasSearched && !searchError && resultCount === 0 && (
          <div
            data-testid={`cve-empty-${id}`}
            className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2 text-[11px] text-gray-400"
          >
            No matching CVEs found in NIST NVD for{' '}
            <span className="font-mono text-gray-300">
              {data.lastCheckedQuery}
            </span>
            .
          </div>
        )}

        {/* Scrollable CVE List */}
        {resultCount > 0 && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[11px] text-gray-400">
              <span className="truncate font-medium text-gray-300">
                Vulnerabilities
                {data.lastCheckedQuery ? ` · ${data.lastCheckedQuery}` : ''}
              </span>
              <span className="shrink-0 font-mono text-[10px] tabular-nums text-gray-500">
                {resultCount} found
              </span>
            </div>

            <ul
              data-testid={`cve-results-list-${id}`}
              className="nodrag nowheel max-h-72 divide-y divide-gray-800 overflow-y-auto rounded-md border border-gray-800 bg-gray-950"
            >
              {data.results.map((cve) => (
                <li key={cve.id} className="space-y-1.5 px-2.5 py-2">
                  <div className="flex items-center justify-between gap-2">
                    <a
                      href={cve.nvdUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="nodrag inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-gray-100 underline-offset-2 hover:underline"
                    >
                      <span>{cve.id}</span>
                      <ExternalLink className="h-2.5 w-2.5 text-gray-400" />
                    </a>

                    <div className="flex shrink-0 items-center gap-1.5">
                      {cve.baseScore !== null && (
                        <span className="font-mono text-[10px] font-medium tabular-nums text-gray-300">
                          {cve.baseScore.toFixed(1)}
                        </span>
                      )}
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wide leading-none ${severityBadgeClass(cve.baseSeverity)}`}
                      >
                        {cve.baseSeverity}
                      </span>
                    </div>
                  </div>

                  <p className="line-clamp-4 text-[10px] leading-relaxed text-gray-400">
                    {cve.description}
                  </p>
                </li>
              ))}
            </ul>
          </div>
        )}

        {/* LLM Synthesis: Exploit & Remediation Analysis */}
        {resultCount > 0 && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyze}
              disabled={isAnalyzing}
              data-testid={`cve-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing vulnerabilities...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Vulnerabilities</span>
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
                data-testid={`cve-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Vulnerability Risk Analysis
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
