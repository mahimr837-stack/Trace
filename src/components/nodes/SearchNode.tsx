import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import { ExternalLink, Loader2, Search } from 'lucide-react';
import type { SearchNodeData } from '../../types/osint';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

export function SearchNode({ id, data, selected }: NodeProps<SearchNodeData>) {
  const updateSearchNodeData = useCanvasStore((s) => s.updateSearchNodeData);
  const runWebSearchForNode = useCanvasStore((s) => s.runWebSearchForNode);
  const isSearching = useCanvasStore((s) => Boolean(s.searchingWebIds[id]));

  const [searchError, setSearchError] = useState<string | null>(null);

  const resultCount = data.results.length;

  const handleSearch = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isSearching) return;
    setSearchError(null);
    const res = await runWebSearchForNode(id);
    if (!res.ok && res.error) {
      setSearchError(res.error);
    }
  };

  return (
    <div
      data-testid={`search-node-${id}`}
      className={`w-[360px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Single Output Handle */}
      <Handle
        id={HANDLE_IDS.SEARCH_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <Search
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateSearchNodeData(id, { title: e.target.value })}
          aria-label="Web Search node title"
          placeholder="Web Search"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          SEARCH
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        <form onSubmit={handleSearch} className="space-y-2">
          <input
            type="text"
            data-testid={`search-query-input-${id}`}
            value={data.query}
            onChange={(e) => {
              setSearchError(null);
              updateSearchNodeData(id, { query: e.target.value });
            }}
            placeholder='site:example.com OR "target query"'
            aria-label="Web search query"
            className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
          />

          <button
            type="submit"
            disabled={isSearching || !data.query.trim()}
            data-testid={`search-web-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isSearching ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Searching Web...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Search Web</span>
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
            data-testid={`search-empty-${id}`}
            className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2 text-[11px] text-gray-400"
          >
            No web results returned for{' '}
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
              <span className="shrink-0 tabular-nums">{resultCount} found</span>
            </div>

            <ul
              data-testid={`search-results-list-${id}`}
              className="nodrag nowheel max-h-72 divide-y divide-gray-800 overflow-y-auto rounded-md border border-gray-800 bg-gray-950"
            >
              {data.results.map((item, idx) => (
                <li
                  key={`${item.url}-${idx}`}
                  className="space-y-1 px-2.5 py-2"
                >
                  <div className="text-xs font-medium leading-snug text-gray-100">
                    {item.title}
                  </div>

                  {item.snippet && (
                    <p className="line-clamp-3 text-[11px] leading-relaxed text-gray-400">
                      {item.snippet}
                    </p>
                  )}

                  <a
                    href={item.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    title={item.url}
                    className="inline-flex max-w-full items-center gap-1 font-mono text-[10px] text-gray-300 underline-offset-2 hover:text-gray-100 hover:underline"
                  >
                    <span className="truncate">{item.url}</span>
                    <ExternalLink className="h-2.5 w-2.5 shrink-0 text-gray-500" />
                  </a>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </div>
  );
}
