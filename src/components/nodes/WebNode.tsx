import { useMemo, useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  ChevronDown,
  ChevronRight,
  Code,
  ExternalLink,
  Loader2,
  Search,
  Sparkles,
} from 'lucide-react';
import type { WebNodeData } from '../../types/osint';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

export function WebNode({ id, data, selected }: NodeProps<WebNodeData>) {
  const updateWebNodeData = useCanvasStore((s) => s.updateWebNodeData);
  const runWebReconForNode = useCanvasStore((s) => s.runWebReconForNode);
  const analyzeWebArchitectureForNode = useCanvasStore(
    (s) => s.analyzeWebArchitectureForNode,
  );
  const isScanning = useCanvasStore((s) => Boolean(s.scanningWebIds[id]));
  const isAnalyzing = useCanvasStore((s) => Boolean(s.analyzingWebArchIds[id]));

  const [overviewOpen, setOverviewOpen] = useState(true);
  const [techOpen, setTechOpen] = useState(true);
  const [headersOpen, setHeadersOpen] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const result = data.lastResult;

  const headerEntries = useMemo(
    () => (result ? Object.entries(result.headers) : []),
    [result],
  );

  const groupedTechnologies = useMemo(() => {
    if (!result) return [];
    const groups = new Map<string, string[]>();
    for (const tech of result.technologies) {
      const list = groups.get(tech.category) ?? [];
      list.push(tech.name);
      groups.set(tech.category, list);
    }
    return Array.from(groups.entries());
  }, [result]);

  const handleScan = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isScanning) return;
    setScanError(null);
    setAiError(null);
    const res = await runWebReconForNode(id);
    if (!res.ok && res.error) setScanError(res.error);
  };

  const handleAnalyze = async () => {
    if (isAnalyzing || !result) return;
    setAiError(null);
    const res = await analyzeWebArchitectureForNode(id);
    if (!res.ok && res.error) setAiError(res.error);
  };

  return (
    <div
      data-testid={`web-node-${id}`}
      className={`w-[340px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      <Handle
        id={HANDLE_IDS.WEB_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />
      <Handle
        id={HANDLE_IDS.WEB_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <Code
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateWebNodeData(id, { title: e.target.value })}
          aria-label="Web node title"
          placeholder="Web Stack"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          WEB
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        {/* URL Form */}
        <form onSubmit={handleScan} className="space-y-2">
          <input
            type="text"
            data-testid={`web-url-input-${id}`}
            value={data.urlInput}
            onChange={(e) => {
              setScanError(null);
              updateWebNodeData(id, { urlInput: e.target.value });
            }}
            placeholder="https://example.com"
            aria-label="Target website URL"
            className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
          />

          <button
            type="submit"
            disabled={isScanning || !data.urlInput.trim()}
            data-testid={`web-scan-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isScanning ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Scanning stack...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Scan Stack</span>
              </>
            )}
          </button>
        </form>

        {scanError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {scanError}
          </div>
        )}

        {/* Collapsible Recon Results */}
        {result && (
          <div className="space-y-2">
            {/* Overview Section */}
            <div className="overflow-hidden rounded-md border border-gray-800 bg-gray-950">
              <button
                type="button"
                onClick={() => setOverviewOpen((prev) => !prev)}
                data-testid={`web-overview-toggle-${id}`}
                aria-expanded={overviewOpen}
                className="nodrag flex w-full items-center justify-between px-2.5 py-1.5 text-left text-[11px] font-medium text-gray-200 transition-colors hover:bg-gray-900"
              >
                <span className="inline-flex items-center gap-1.5">
                  {overviewOpen ? (
                    <ChevronDown className="h-3.5 w-3.5 text-gray-400" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5 text-gray-400" />
                  )}
                  <span>Overview</span>
                </span>
                <span className="font-mono text-[10px] tabular-nums text-gray-400">
                  HTTP {result.status}
                </span>
              </button>

              {overviewOpen && (
                <div
                  data-testid={`web-overview-panel-${id}`}
                  className="space-y-1.5 border-t border-gray-800 px-2.5 py-2 text-[11px]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[10px] uppercase tracking-wide text-gray-500">
                      Target
                    </span>
                    <a
                      href={result.meta.finalUrl || result.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex min-w-0 items-center gap-1 font-mono text-[10px] text-gray-300 underline-offset-2 transition-colors hover:text-gray-100 hover:underline"
                    >
                      <span className="truncate">
                        {(result.meta.finalUrl || result.url).replace(
                          /^https?:\/\//,
                          '',
                        )}
                      </span>
                      <ExternalLink className="h-2.5 w-2.5 shrink-0" />
                    </a>
                  </div>

                  <div>
                    <div className="text-[10px] uppercase tracking-wide text-gray-500">
                      Title
                    </div>
                    <p className="text-xs font-medium text-gray-100">
                      {result.meta.title ?? (
                        <span className="font-normal text-gray-500">
                          No page title
                        </span>
                      )}
                    </p>
                  </div>

                  <div>
                    <div className="text-[10px] uppercase tracking-wide text-gray-500">
                      Description
                    </div>
                    <p className="text-[11px] leading-snug text-gray-300">
                      {result.meta.description ?? (
                        <span className="text-gray-500">
                          No meta description
                        </span>
                      )}
                    </p>
                  </div>
                </div>
              )}
            </div>

            {/* Technologies Section */}
            <div className="overflow-hidden rounded-md border border-gray-800 bg-gray-950">
              <button
                type="button"
                onClick={() => setTechOpen((prev) => !prev)}
                data-testid={`web-tech-toggle-${id}`}
                aria-expanded={techOpen}
                className="nodrag flex w-full items-center justify-between px-2.5 py-1.5 text-left text-[11px] font-medium text-gray-200 transition-colors hover:bg-gray-900"
              >
                <span className="inline-flex items-center gap-1.5">
                  {techOpen ? (
                    <ChevronDown className="h-3.5 w-3.5 text-gray-400" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5 text-gray-400" />
                  )}
                  <span>Technologies</span>
                </span>
                <span className="tabular-nums text-[10px] text-gray-400">
                  {result.technologies.length}
                </span>
              </button>

              {techOpen && (
                <div
                  data-testid={`web-tech-panel-${id}`}
                  className="nodrag nowheel max-h-44 space-y-2 overflow-y-auto border-t border-gray-800 px-2.5 py-2"
                >
                  {groupedTechnologies.length > 0 ? (
                    groupedTechnologies.map(([category, names]) => (
                      <div key={category} className="space-y-1">
                        <div className="text-[10px] font-medium uppercase tracking-wide text-gray-500">
                          {category}
                        </div>
                        <div className="flex flex-wrap gap-1">
                          {names.map((name) => (
                            <span
                              key={`${category}-${name}`}
                              className="rounded border border-gray-700 bg-gray-800 px-1.5 py-0.5 text-[10px] leading-none text-gray-200"
                            >
                              {name}
                            </span>
                          ))}
                        </div>
                      </div>
                    ))
                  ) : (
                    <p className="text-[11px] text-gray-500">
                      No known stack signatures detected.
                    </p>
                  )}
                </div>
              )}
            </div>

            {/* Raw HTTP Headers Section */}
            <div className="overflow-hidden rounded-md border border-gray-800 bg-gray-950">
              <button
                type="button"
                onClick={() => setHeadersOpen((prev) => !prev)}
                data-testid={`web-headers-toggle-${id}`}
                aria-expanded={headersOpen}
                className="nodrag flex w-full items-center justify-between px-2.5 py-1.5 text-left text-[11px] font-medium text-gray-200 transition-colors hover:bg-gray-900"
              >
                <span className="inline-flex items-center gap-1.5">
                  {headersOpen ? (
                    <ChevronDown className="h-3.5 w-3.5 text-gray-400" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5 text-gray-400" />
                  )}
                  <span>Headers</span>
                </span>
                <span className="tabular-nums text-[10px] text-gray-400">
                  {headerEntries.length}
                </span>
              </button>

              {headersOpen && (
                <div
                  data-testid={`web-headers-panel-${id}`}
                  className="nodrag nowheel max-h-48 overflow-y-auto border-t border-gray-800"
                >
                  {headerEntries.length > 0 ? (
                    <ul className="divide-y divide-gray-800 font-mono text-[10px]">
                      {headerEntries.map(([key, value]) => (
                        <li key={key} className="px-2.5 py-1.5 break-all">
                          <span className="font-medium text-gray-400">
                            {key}:{' '}
                          </span>
                          <span className="text-gray-200">{value}</span>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="px-2.5 py-2 text-[11px] text-gray-500">
                      No response headers captured.
                    </p>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        {/* LLM Synthesis: Architecture & Security Analysis */}
        {result && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyze}
              disabled={isAnalyzing}
              data-testid={`web-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing architecture...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Architecture</span>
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
                data-testid={`web-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Architecture Analysis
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
