import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  AtSign,
  ExternalLink,
  Loader2,
  Search,
  Sparkles,
} from 'lucide-react';
import type { BlueskyNodeData } from '../../types/osint';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';
import { IntelProvenanceBadge } from './IntelProvenanceBadge';

function formatCount(value: number): string {
  if (Math.abs(value) >= 1_000_000) return `${(value / 1_000_000).toFixed(1)}M`;
  if (Math.abs(value) >= 1_000) return `${(value / 1_000).toFixed(1)}k`;
  return String(value);
}

function formatTimestamp(iso: string): string {
  if (!iso) return 'Unknown';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.toISOString().slice(0, 10)} ${d.toISOString().slice(11, 16)}Z`;
}

export function BlueskyNode({ id, data, selected }: NodeProps<BlueskyNodeData>) {
  const updateBlueskyNodeData = useCanvasStore((s) => s.updateBlueskyNodeData);
  const runBlueskyIntelForNode = useCanvasStore(
    (s) => s.runBlueskyIntelForNode,
  );
  const analyzeBlueskyBehaviorForNode = useCanvasStore(
    (s) => s.analyzeBlueskyBehaviorForNode,
  );
  const isFetching = useCanvasStore((s) => Boolean(s.analyzingBlueskyIds[id]));
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingBlueskyBehaviorIds[id]),
  );

  const [lookupError, setLookupError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const result = data.lastResult;
  const recentFive = result ? result.recentPosts.slice(0, 5) : [];

  const handleAnalyzeProfile = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isFetching) return;
    setLookupError(null);
    setAiError(null);
    const res = await runBlueskyIntelForNode(id);
    if (!res.ok && res.error) setLookupError(res.error);
  };

  const handleAnalyzeBehavior = async () => {
    if (isAnalyzing || !result) return;
    setAiError(null);
    const res = await analyzeBlueskyBehaviorForNode(id);
    if (!res.ok && res.error) setAiError(res.error);
  };

  return (
    <div
      data-testid={`bluesky-node-${id}`}
      className={`w-[340px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      <Handle
        id={HANDLE_IDS.BLUESKY_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />
      <Handle
        id={HANDLE_IDS.BLUESKY_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <AtSign
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateBlueskyNodeData(id, { title: e.target.value })}
          aria-label="Bluesky Intel node title"
          placeholder="Bluesky Intel"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          ATPROTO
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        {/* Handle Input Form */}
        <form onSubmit={handleAnalyzeProfile} className="space-y-2">
          <div className="flex items-center rounded-md border border-gray-700 bg-gray-950 focus-within:border-gray-500">
            <span className="select-none pl-2.5 font-mono text-xs text-gray-500">
              @
            </span>
            <input
              type="text"
              data-testid={`bluesky-handle-input-${id}`}
              value={data.handleInput}
              onChange={(e) => {
                setLookupError(null);
                updateBlueskyNodeData(id, { handleInput: e.target.value });
              }}
              placeholder="jay.bsky.team"
              aria-label="Bluesky handle"
              className="nodrag min-w-0 flex-1 bg-transparent px-1.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={isFetching || !data.handleInput.trim()}
            data-testid={`bluesky-analyze-profile-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isFetching ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Analyzing Profile...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Analyze Profile</span>
              </>
            )}
          </button>
        </form>

        <IntelProvenanceBadge metadata={data.metadata} />

        {lookupError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {lookupError}
          </div>
        )}

        {/* Results */}
        {result && (
          <div data-testid={`bluesky-results-${id}`} className="space-y-2.5">
            {result.warnings && result.warnings.length > 0 && (
              <div className="space-y-0.5 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-1.5 text-[10px] text-gray-400">
                {result.warnings.map((w, idx) => (
                  <p key={idx}>{w}</p>
                ))}
              </div>
            )}

            {/* Profile Card */}
            <div className="space-y-2 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="truncate text-xs font-medium text-gray-100">
                    {result.profile.displayName}
                  </div>
                  <a
                    href={result.profile.profileUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="nodrag inline-flex max-w-full items-center gap-1 font-mono text-[10px] text-gray-400 underline-offset-2 hover:text-gray-200 hover:underline"
                  >
                    <span className="truncate">@{result.profile.handle}</span>
                    <ExternalLink className="h-2.5 w-2.5 shrink-0 text-gray-500" />
                  </a>
                </div>
                {result.profile.createdAt && (
                  <span className="shrink-0 font-mono text-[9px] text-gray-500">
                    {result.profile.createdAt.slice(0, 10)}
                  </span>
                )}
              </div>

              {result.profile.description && (
                <p className="whitespace-pre-wrap break-words text-[10px] leading-snug text-gray-300">
                  {result.profile.description}
                </p>
              )}

              <div className="grid grid-cols-3 gap-1.5 pt-0.5">
                <div className="rounded border border-gray-800 bg-gray-900 px-2 py-1">
                  <div className="text-[9px] uppercase tracking-wide text-gray-500">
                    Followers
                  </div>
                  <div className="font-mono text-[11px] tabular-nums text-gray-100">
                    {formatCount(result.profile.followersCount)}
                  </div>
                </div>

                <div className="rounded border border-gray-800 bg-gray-900 px-2 py-1">
                  <div className="text-[9px] uppercase tracking-wide text-gray-500">
                    Follows
                  </div>
                  <div className="font-mono text-[11px] tabular-nums text-gray-100">
                    {formatCount(result.profile.followsCount)}
                  </div>
                </div>

                <div className="rounded border border-gray-800 bg-gray-900 px-2 py-1">
                  <div className="text-[9px] uppercase tracking-wide text-gray-500">
                    Posts
                  </div>
                  <div className="font-mono text-[11px] tabular-nums text-gray-100">
                    {formatCount(result.profile.postsCount)}
                  </div>
                </div>
              </div>
            </div>

            {/* Recent Activity (Top 5) */}
            <div className="space-y-1.5 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2">
              <div className="flex items-center justify-between text-[10px] text-gray-400">
                <span className="font-medium uppercase tracking-wide">
                  Recent Activity
                </span>
                <span className="font-mono tabular-nums text-gray-500">
                  {recentFive.length} shown
                </span>
              </div>

              {recentFive.length > 0 ? (
                <ul
                  data-testid={`bluesky-activity-${id}`}
                  className="nodrag nowheel max-h-52 divide-y divide-gray-800 overflow-y-auto"
                >
                  {recentFive.map((item) => (
                    <li
                      key={item.uri}
                      className="space-y-0.5 py-1.5 first:pt-0 last:pb-0"
                    >
                      <div className="flex items-center justify-between gap-2 text-[10px]">
                        <span className="truncate font-mono text-gray-500">
                          {formatTimestamp(item.createdAt)}
                        </span>
                        <div className="flex shrink-0 items-center gap-1.5">
                          <span className="rounded border border-gray-800 bg-gray-900 px-1 py-0.5 font-mono text-[9px] uppercase text-gray-400">
                            {item.kind}
                          </span>
                          <a
                            href={item.postUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            aria-label="Open on Bluesky"
                            className="nodrag text-gray-500 hover:text-gray-200"
                          >
                            <ExternalLink className="h-2.5 w-2.5" />
                          </a>
                        </div>
                      </div>
                      <p className="line-clamp-3 whitespace-pre-wrap break-words text-[10px] leading-snug text-gray-200">
                        {item.text}
                      </p>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="font-mono text-[10px] text-gray-600">
                  No recent public posts
                </p>
              )}
            </div>
          </div>
        )}

        {/* LLM Synthesis: Behavioral Profiling */}
        {result && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzeBehavior}
              disabled={isAnalyzing}
              data-testid={`bluesky-analyze-behavior-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing behavior...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Behavior</span>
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
                data-testid={`bluesky-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Behavioral Profile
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
