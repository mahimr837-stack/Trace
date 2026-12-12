import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  ExternalLink,
  Loader2,
  MapPin,
  Search,
  ShoppingBag,
  Sparkles,
} from 'lucide-react';
import type { BikroyNodeData } from '../../types/osint';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';
import { IntelProvenanceBadge } from './IntelProvenanceBadge';

export function BikroyNode({ id, data, selected }: NodeProps<BikroyNodeData>) {
  const updateBikroyNodeData = useCanvasStore((s) => s.updateBikroyNodeData);
  const runBikroySearchForNode = useCanvasStore(
    (s) => s.runBikroySearchForNode,
  );
  const analyzeBikroySellerForNode = useCanvasStore(
    (s) => s.analyzeBikroySellerForNode,
  );
  const isSearching = useCanvasStore((s) => Boolean(s.searchingBikroyIds[id]));
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingBikroySellerIds[id]),
  );

  const [searchError, setSearchError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const handleSearch = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isSearching) return;
    setSearchError(null);
    setAiError(null);
    const res = await runBikroySearchForNode(id);
    if (!res.ok && res.error) {
      setSearchError(res.error);
    }
  };

  const handleAnalyzeSeller = async () => {
    if (isAnalyzing || data.results.length === 0) return;
    setAiError(null);
    const res = await analyzeBikroySellerForNode(id);
    if (!res.ok && res.error) {
      setAiError(res.error);
    }
  };

  return (
    <div
      data-testid={`bikroy-node-${id}`}
      className={`w-[350px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Target Handle */}
      <Handle
        id={HANDLE_IDS.BIKROY_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Source Handle */}
      <Handle
        id={HANDLE_IDS.BIKROY_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <ShoppingBag
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateBikroyNodeData(id, { title: e.target.value })}
          aria-label="Bikroy node title"
          placeholder="Bikroy BD Intel"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          BD
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        <form onSubmit={handleSearch} className="space-y-2">
          <input
            type="text"
            data-testid={`bikroy-query-input-${id}`}
            value={data.queryInput}
            onChange={(e) => {
              setSearchError(null);
              updateBikroyNodeData(id, { queryInput: e.target.value });
            }}
            placeholder="01711000000 or seller / item name"
            aria-label="Phone number or name for Bikroy search"
            className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
          />

          <button
            type="submit"
            disabled={isSearching || !data.queryInput.trim()}
            data-testid={`bikroy-search-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isSearching ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Searching Bikroy...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Search Bikroy</span>
              </>
            )}
          </button>
        </form>

        <IntelProvenanceBadge metadata={data.metadata} />

        {searchError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {searchError}
          </div>
        )}

        {/* Results */}
        {data.hasSearched && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[11px] text-gray-400">
              <span className="font-medium text-gray-300">Active Listings</span>
              <span className="font-mono text-[10px] tabular-nums text-gray-500">
                {data.results.length} found
              </span>
            </div>

            {data.results.length > 0 ? (
              <ul
                data-testid={`bikroy-results-list-${id}`}
                className="nodrag nowheel max-h-56 divide-y divide-gray-800 overflow-y-auto rounded-md border border-gray-800 bg-gray-950"
              >
                {data.results.map((item, idx) => (
                  <li
                    key={`${item.url}-${idx}`}
                    className="space-y-1 px-2.5 py-2"
                  >
                    <a
                      href={item.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="group flex items-start justify-between gap-1.5 text-[11px] font-medium leading-snug text-gray-100 hover:underline"
                    >
                      <span className="min-w-0 break-words">{item.title}</span>
                      <ExternalLink className="mt-0.5 h-3 w-3 shrink-0 text-gray-500 group-hover:text-gray-300" />
                    </a>

                    <div className="flex flex-wrap items-center justify-between gap-2 text-[10px]">
                      {item.price ? (
                        <span className="rounded border border-gray-700 bg-gray-900 px-1.5 py-0.5 font-mono text-gray-200">
                          {item.price}
                        </span>
                      ) : (
                        <span className="text-gray-600">Price N/A</span>
                      )}

                      {item.location && (
                        <span className="inline-flex items-center gap-1 truncate text-gray-400">
                          <MapPin className="h-2.5 w-2.5 shrink-0 text-gray-500" />
                          <span className="truncate">{item.location}</span>
                        </span>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            ) : (
              <div className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2 text-[11px] text-gray-400">
                No active Bikroy listings found for{' '}
                <span className="font-mono text-gray-300">
                  {data.lastCheckedQuery || data.queryInput}
                </span>
                .
              </div>
            )}
          </div>
        )}

        {/* LLM Synthesis: Seller Profiling */}
        {data.hasSearched && data.results.length > 0 && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzeSeller}
              disabled={isAnalyzing}
              data-testid={`bikroy-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing seller...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Seller</span>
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
                data-testid={`bikroy-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Seller Profile Analysis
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
