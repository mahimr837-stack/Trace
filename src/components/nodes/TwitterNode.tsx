import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  ExternalLink,
  Heart,
  Loader2,
  MessageCircle,
  Repeat2,
  Search,
  Sparkles,
} from 'lucide-react';
import type { TwitterNodeData } from '../../types/osint';
import { formatTwitterCount } from '../../utils/twitterIntel';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';
import { IntelProvenanceBadge } from './IntelProvenanceBadge';

export function TwitterNode({
  id,
  data,
  selected,
}: NodeProps<TwitterNodeData>) {
  const updateTwitterNodeData = useCanvasStore((s) => s.updateTwitterNodeData);
  const runTwitterIntelForNode = useCanvasStore(
    (s) => s.runTwitterIntelForNode,
  );
  const analyzeTwitterBehaviorForNode = useCanvasStore(
    (s) => s.analyzeTwitterBehaviorForNode,
  );
  const isFetching = useCanvasStore((s) => Boolean(s.analyzingTwitterIds[id]));
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingTwitterBehaviorIds[id]),
  );

  const [fetchError, setFetchError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const result = data.lastResult;

  const handleFetch = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isFetching) return;
    setFetchError(null);
    setAiError(null);
    const res = await runTwitterIntelForNode(id);
    if (!res.ok && res.error) {
      setFetchError(res.error);
    }
  };

  const handleAnalyzeBehavior = async () => {
    if (isAnalyzing || !result) return;
    setAiError(null);
    const res = await analyzeTwitterBehaviorForNode(id);
    if (!res.ok && res.error) {
      setAiError(res.error);
    }
  };

  return (
    <div
      data-testid={`twitter-node-${id}`}
      className={`w-[350px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Target Handle */}
      <Handle
        id={HANDLE_IDS.TWITTER_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Source Handle */}
      <Handle
        id={HANDLE_IDS.TWITTER_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <MessageCircle
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) =>
            updateTwitterNodeData(id, { title: e.target.value })
          }
          aria-label="X / Twitter node title"
          placeholder="X / Twitter Intel"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          X
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        <form onSubmit={handleFetch} className="space-y-2">
          <input
            type="text"
            data-testid={`twitter-username-input-${id}`}
            value={data.usernameInput}
            onChange={(e) => {
              setFetchError(null);
              updateTwitterNodeData(id, { usernameInput: e.target.value });
            }}
            placeholder="@username or x.com/handle"
            aria-label="Twitter or X username"
            className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
          />

          <button
            type="submit"
            disabled={isFetching || !data.usernameInput.trim()}
            data-testid={`twitter-analyze-profile-btn-${id}`}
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

        {fetchError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {fetchError}
          </div>
        )}

        {/* Profile & Tweets */}
        {result && (
          <div className="space-y-2.5">
            {/* Profile Bio Card */}
            <div
              data-testid={`twitter-profile-${id}`}
              className="space-y-1.5 rounded-md border border-gray-800 bg-gray-950 p-2.5"
            >
              <div className="flex items-baseline justify-between gap-2">
                <div className="min-w-0">
                  {result.profile.name && (
                    <div className="truncate text-xs font-semibold text-gray-100">
                      {result.profile.name}
                    </div>
                  )}
                  <a
                    href={`https://x.com/${encodeURIComponent(result.profile.username)}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="nodrag inline-flex items-center gap-1 font-mono text-[11px] text-gray-400 underline-offset-2 hover:text-gray-200 hover:underline"
                  >
                    <span>@{result.profile.username}</span>
                    <ExternalLink className="h-2.5 w-2.5" />
                  </a>
                </div>
                {result.profile.followers_count !== null && (
                  <div className="shrink-0 text-right">
                    <div className="font-mono text-xs font-semibold tabular-nums text-gray-100">
                      {formatTwitterCount(result.profile.followers_count)}
                    </div>
                    <div className="text-[9px] uppercase tracking-wide text-gray-500">
                      Followers
                    </div>
                  </div>
                )}
              </div>

              {result.profile.description && (
                <p className="text-[11px] leading-relaxed text-gray-300">
                  {result.profile.description}
                </p>
              )}
            </div>

            {/* Recent Tweets List */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[11px] text-gray-400">
                <span className="font-medium text-gray-300">Recent Tweets</span>
                <span className="font-mono text-[10px] tabular-nums text-gray-500">
                  {result.tweets.length} shown
                </span>
              </div>

              {result.tweets.length > 0 ? (
                <ul
                  data-testid={`twitter-tweets-list-${id}`}
                  className="nodrag nowheel max-h-64 divide-y divide-gray-800 overflow-y-auto rounded-md border border-gray-800 bg-gray-950"
                >
                  {result.tweets.map((tweet) => (
                    <li key={tweet.id} className="space-y-1.5 px-2.5 py-2">
                      <p className="whitespace-pre-wrap break-words text-[11px] leading-relaxed text-gray-200">
                        {tweet.full_text}
                      </p>
                      <div className="flex items-center justify-between gap-2 text-[10px] text-gray-500">
                        <a
                          href={tweet.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="nodrag truncate font-mono hover:text-gray-300 hover:underline"
                        >
                          {tweet.created_at}
                        </a>
                        <div className="flex shrink-0 items-center gap-2.5 font-mono tabular-nums text-gray-400">
                          <span className="inline-flex items-center gap-0.5">
                            <Heart className="h-2.5 w-2.5 text-gray-500" />
                            {formatTwitterCount(tweet.favorite_count)}
                          </span>
                          <span className="inline-flex items-center gap-0.5">
                            <Repeat2 className="h-2.5 w-2.5 text-gray-500" />
                            {formatTwitterCount(tweet.retweet_count)}
                          </span>
                        </div>
                      </div>
                    </li>
                  ))}
                </ul>
              ) : (
                <div
                  data-testid={`twitter-tweets-empty-${id}`}
                  className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2 text-[11px] text-gray-400"
                >
                  No recent public tweets returned for @{result.profile.username}.
                </div>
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
              data-testid={`twitter-behavior-btn-${id}`}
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
                data-testid={`twitter-ai-analysis-${id}`}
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
