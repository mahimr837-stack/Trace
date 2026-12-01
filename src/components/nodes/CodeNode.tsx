import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  ExternalLink,
  GitBranch,
  Loader2,
  Search,
  Sparkles,
  Star,
} from 'lucide-react';
import type { CodeNodeData } from '../../types/osint';
import type { CodeReconType } from '../../utils/codeRecon';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

function formatStars(count: number): string {
  if (count >= 1_000_000) return `${(count / 1_000_000).toFixed(1)}M`;
  if (count >= 1_000) return `${(count / 1_000).toFixed(1)}k`;
  return String(count);
}

export function CodeNode({ id, data, selected }: NodeProps<CodeNodeData>) {
  const updateCodeNodeData = useCanvasStore((s) => s.updateCodeNodeData);
  const runCodeReconForNode = useCanvasStore((s) => s.runCodeReconForNode);
  const analyzeCodeFootprintForNode = useCanvasStore(
    (s) => s.analyzeCodeFootprintForNode,
  );
  const isSearching = useCanvasStore((s) => Boolean(s.searchingCodeIds[id]));
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingCodeFootprintIds[id]),
  );

  const [searchError, setSearchError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const resultCount = data.results.length;

  const handleSearch = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isSearching) return;
    setSearchError(null);
    setAiError(null);
    const res = await runCodeReconForNode(id);
    if (!res.ok && res.error) setSearchError(res.error);
  };

  const handleAnalyze = async () => {
    if (isAnalyzing || resultCount === 0) return;
    setAiError(null);
    const res = await analyzeCodeFootprintForNode(id);
    if (!res.ok && res.error) setAiError(res.error);
  };

  return (
    <div
      data-testid={`code-node-${id}`}
      className={`w-[340px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      <Handle
        id={HANDLE_IDS.CODE_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />
      <Handle
        id={HANDLE_IDS.CODE_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <GitBranch
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateCodeNodeData(id, { title: e.target.value })}
          aria-label="Code Recon node title"
          placeholder="Code Recon"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          GITHUB
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        {/* Search Form */}
        <form onSubmit={handleSearch} className="space-y-2">
          <div className="flex items-center gap-1.5">
            <select
              aria-label="GitHub search type"
              data-testid={`code-type-select-${id}`}
              value={data.searchType}
              onChange={(e) => {
                setSearchError(null);
                updateCodeNodeData(id, {
                  searchType: e.target.value as CodeReconType,
                });
              }}
              className="nodrag rounded-md border border-gray-700 bg-gray-950 px-2 py-1.5 text-[11px] font-medium text-gray-200 focus:border-gray-500 focus:outline-none"
            >
              <option value="repo">Repositories</option>
              <option value="user">Users</option>
              <option value="code">Code Snippets</option>
            </select>

            <input
              type="text"
              data-testid={`code-query-input-${id}`}
              value={data.query}
              onChange={(e) => {
                setSearchError(null);
                updateCodeNodeData(id, { query: e.target.value });
              }}
              placeholder={
                data.searchType === 'user'
                  ? 'username or org'
                  : data.searchType === 'code'
                    ? 'org:acme API_KEY'
                    : 'user:octocat or topic'
              }
              aria-label="GitHub search query"
              className="nodrag min-w-0 flex-1 rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={isSearching || !data.query.trim()}
            data-testid={`code-search-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isSearching ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Searching GitHub...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Search GitHub</span>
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
            data-testid={`code-empty-${id}`}
            className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2 text-[11px] text-gray-400"
          >
            No GitHub matches found for{' '}
            <span className="font-mono text-gray-300">
              {data.lastCheckedQuery}
            </span>
            .
          </div>
        )}

        {/* Search Results List */}
        {resultCount > 0 && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[11px] text-gray-400">
              <span className="truncate font-medium text-gray-300">
                Results
                {data.lastCheckedQuery ? ` · ${data.lastCheckedQuery}` : ''}
              </span>
              <span className="shrink-0 tabular-nums">{resultCount} shown</span>
            </div>

            <ul
              data-testid={`code-results-list-${id}`}
              className="nodrag nowheel max-h-60 divide-y divide-gray-800 overflow-y-auto rounded-md border border-gray-800 bg-gray-950"
            >
              {data.results.map((item, idx) => {
                if (item.kind === 'user') {
                  return (
                    <li
                      key={`user-${item.id}-${item.login}`}
                      className="flex items-center justify-between gap-2 px-2.5 py-2"
                    >
                      <div className="flex min-w-0 items-center gap-2">
                        {item.avatar_url && (
                          <img
                            src={item.avatar_url}
                            alt=""
                            className="h-6 w-6 shrink-0 rounded-full border border-gray-700 bg-gray-900 object-cover"
                            loading="lazy"
                          />
                        )}
                        <div className="min-w-0">
                          <a
                            href={item.html_url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex max-w-full items-center gap-1 text-xs font-medium text-gray-100 underline-offset-2 hover:underline"
                          >
                            <span className="truncate">{item.login}</span>
                            <ExternalLink className="h-2.5 w-2.5 shrink-0 text-gray-500" />
                          </a>
                          <div className="font-mono text-[10px] text-gray-500">
                            {item.type} · #{item.id}
                          </div>
                        </div>
                      </div>
                    </li>
                  );
                }

                if (item.kind === 'repo') {
                  return (
                    <li
                      key={`repo-${item.full_name}-${idx}`}
                      className="space-y-1 px-2.5 py-2"
                    >
                      <div className="flex items-baseline justify-between gap-2">
                        <a
                          href={item.html_url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex min-w-0 items-center gap-1 font-mono text-[11px] font-medium text-gray-100 underline-offset-2 hover:underline"
                          title={item.full_name}
                        >
                          <span className="truncate">{item.full_name}</span>
                          <ExternalLink className="h-2.5 w-2.5 shrink-0 text-gray-500" />
                        </a>
                        <span className="inline-flex shrink-0 items-center gap-0.5 font-mono text-[10px] tabular-nums text-gray-400">
                          <Star className="h-2.5 w-2.5 text-gray-500" />
                          {formatStars(item.stargazers_count)}
                        </span>
                      </div>

                      {item.description && (
                        <p className="line-clamp-2 text-[10px] leading-snug text-gray-400">
                          {item.description}
                        </p>
                      )}

                      {item.language && (
                        <div className="pt-0.5">
                          <span className="rounded border border-gray-700 bg-gray-800 px-1.5 py-0.5 text-[10px] leading-none text-gray-300">
                            {item.language}
                          </span>
                        </div>
                      )}
                    </li>
                  );
                }

                return (
                  <li
                    key={`code-${item.full_name}-${item.path}-${idx}`}
                    className="space-y-0.5 px-2.5 py-2"
                  >
                    <a
                      href={item.html_url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex max-w-full items-center gap-1 font-mono text-[11px] font-medium text-gray-100 underline-offset-2 hover:underline"
                      title={item.path}
                    >
                      <span className="truncate">{item.path}</span>
                      <ExternalLink className="h-2.5 w-2.5 shrink-0 text-gray-500" />
                    </a>
                    <div className="truncate font-mono text-[10px] text-gray-500">
                      {item.full_name}
                    </div>
                  </li>
                );
              })}
            </ul>
          </div>
        )}

        {/* LLM Synthesis: Developer Footprint Profiling */}
        {resultCount > 0 && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyze}
              disabled={isAnalyzing}
              data-testid={`code-analyze-btn-${id}`}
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
                data-testid={`code-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Developer Footprint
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
