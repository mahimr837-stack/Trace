import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  Check,
  ExternalLink,
  KeyRound,
  Loader2,
  Search,
  Send,
  Sparkles,
} from 'lucide-react';
import type { TelegramGlobalNodeData } from '../../types/osint';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';
import { IntelProvenanceBadge } from './IntelProvenanceBadge';
import { readTelegramCredentialsFromStorage } from '../../utils/telegramGlobalIntel';
import { saveGlobalOsintApiKeys } from '../../utils/globalSettings';

function formatTelegramDate(isoOrRaw: string): string {
  if (!isoOrRaw) return 'Unknown date';
  const parsed = new Date(isoOrRaw);
  if (Number.isNaN(parsed.getTime())) return isoOrRaw;
  return parsed.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

export function TelegramGlobalNode({
  id,
  data,
  selected,
}: NodeProps<TelegramGlobalNodeData>) {
  const updateTelegramGlobalNodeData = useCanvasStore(
    (s) => s.updateTelegramGlobalNodeData,
  );
  const runTelegramGlobalSearchForNode = useCanvasStore(
    (s) => s.runTelegramGlobalSearchForNode,
  );
  const analyzeTelegramLeaksForNode = useCanvasStore(
    (s) => s.analyzeTelegramLeaksForNode,
  );
  const isSearching = useCanvasStore((s) =>
    Boolean(s.searchingTelegramGlobalIds[id]),
  );
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingTelegramLeaksIds[id]),
  );

  const [searchError, setSearchError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);
  const [showCreds, setShowCreds] = useState(false);
  const [credsDraft, setCredsDraft] = useState(() =>
    readTelegramCredentialsFromStorage(),
  );
  const [credsSavedNotice, setCredsSavedNotice] = useState(false);

  const storedCreds = readTelegramCredentialsFromStorage();
  const hasStoredCreds = Boolean(
    storedCreds.apiId && storedCreds.apiHash && storedCreds.session,
  );

  const handleToggleCreds = () => {
    if (!showCreds) {
      setCredsDraft(readTelegramCredentialsFromStorage());
      setCredsSavedNotice(false);
    }
    setShowCreds((prev) => !prev);
  };

  const handleSaveCreds = () => {
    saveGlobalOsintApiKeys({
      telegramApiId: credsDraft.apiId,
      telegramApiHash: credsDraft.apiHash,
      telegramSession: credsDraft.session,
    });
    setCredsSavedNotice(true);
    setSearchError(null);
    setTimeout(() => {
      setCredsSavedNotice(false);
      setShowCreds(false);
    }, 600);
  };

  const handleSearch = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isSearching) return;
    setSearchError(null);
    setAiError(null);
    const res = await runTelegramGlobalSearchForNode(id);
    if (!res.ok && res.error) {
      setSearchError(res.error);
    }
  };

  const handleAnalyzeLeaks = async () => {
    if (isAnalyzing || data.results.length === 0) return;
    setAiError(null);
    const res = await analyzeTelegramLeaksForNode(id);
    if (!res.ok && res.error) {
      setAiError(res.error);
    }
  };

  return (
    <div
      data-testid={`telegram-global-node-${id}`}
      className={`w-[360px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Target Handle */}
      <Handle
        id={HANDLE_IDS.TELEGRAM_GLOBAL_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Source Handle */}
      <Handle
        id={HANDLE_IDS.TELEGRAM_GLOBAL_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <Send
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) =>
            updateTelegramGlobalNodeData(id, { title: e.target.value })
          }
          aria-label="Telegram Global node title"
          placeholder="Telegram Global Search"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <button
          type="button"
          onClick={handleToggleCreds}
          data-testid={`telegram-creds-toggle-${id}`}
          title="Configure Telegram MTProto Credentials (saved in localStorage)"
          className={`nodrag inline-flex shrink-0 items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-medium transition-colors ${
            hasStoredCreds
              ? 'border-gray-700 bg-gray-950 text-gray-300 hover:border-gray-600'
              : 'border-gray-700 bg-gray-800 text-gray-200 hover:bg-gray-700'
          }`}
        >
          <KeyRound className="h-2.5 w-2.5 text-gray-400" />
          <span>{hasStoredCreds ? 'MTProto' : 'Set Keys'}</span>
        </button>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        {/* Optional Inline Credentials Drawer (syncs with localStorage) */}
        {showCreds && (
          <div
            data-testid={`telegram-creds-panel-${id}`}
            className="space-y-2 rounded-md border border-gray-800 bg-gray-950 p-2.5"
          >
            <div className="flex items-center justify-between">
              <span className="text-[10px] font-medium uppercase tracking-wide text-gray-400">
                Telegram MTProto Keys (localStorage)
              </span>
            </div>
            <input
              type="text"
              value={credsDraft.apiId}
              onChange={(e) =>
                setCredsDraft((prev) => ({ ...prev, apiId: e.target.value }))
              }
              placeholder="API ID (e.g. 12345678)"
              aria-label="Telegram API ID"
              className="nodrag w-full rounded border border-gray-800 bg-gray-900 px-2 py-1 font-mono text-[11px] text-gray-100 placeholder-gray-600 focus:border-gray-600 focus:outline-none"
            />
            <input
              type="password"
              value={credsDraft.apiHash}
              onChange={(e) =>
                setCredsDraft((prev) => ({ ...prev, apiHash: e.target.value }))
              }
              placeholder="API Hash (32-char hex)"
              aria-label="Telegram API Hash"
              className="nodrag w-full rounded border border-gray-800 bg-gray-900 px-2 py-1 font-mono text-[11px] text-gray-100 placeholder-gray-600 focus:border-gray-600 focus:outline-none"
            />
            <input
              type="password"
              value={credsDraft.session}
              onChange={(e) =>
                setCredsDraft((prev) => ({ ...prev, session: e.target.value }))
              }
              placeholder="GramJS StringSession"
              aria-label="Telegram StringSession"
              className="nodrag w-full rounded border border-gray-800 bg-gray-900 px-2 py-1 font-mono text-[11px] text-gray-100 placeholder-gray-600 focus:border-gray-600 focus:outline-none"
            />
            <button
              type="button"
              onClick={handleSaveCreds}
              className="nodrag flex w-full items-center justify-center gap-1 rounded border border-gray-700 bg-gray-800 px-2.5 py-1 text-[11px] font-medium text-gray-100 hover:bg-gray-700"
            >
              <Check className="h-3 w-3" />
              <span>{credsSavedNotice ? 'Saved' : 'Save to Browser'}</span>
            </button>
          </div>
        )}

        <form onSubmit={handleSearch} className="space-y-2">
          <input
            type="text"
            data-testid={`telegram-global-query-input-${id}`}
            value={data.queryInput}
            onChange={(e) => {
              setSearchError(null);
              updateTelegramGlobalNodeData(id, { queryInput: e.target.value });
            }}
            placeholder="Phone, NID, or email (e.g., +88017...)"
            aria-label="Query for Telegram Global Search"
            className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
          />

          <button
            type="submit"
            disabled={isSearching || !data.queryInput.trim()}
            data-testid={`telegram-global-search-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isSearching ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Searching Public Channels...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Search Global Telegram</span>
              </>
            )}
          </button>
        </form>

        <IntelProvenanceBadge metadata={data.metadata} />

        {searchError && (
          <div
            role="alert"
            data-testid={`telegram-global-error-${id}`}
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-2 text-[11px] leading-relaxed text-red-400"
          >
            {searchError}
          </div>
        )}

        {data.hasSearched && !isSearching && (
          <div className="space-y-2.5">
            <div className="flex items-center justify-between border-b border-gray-800 pb-1.5">
              <span className="text-[10px] font-medium uppercase tracking-wide text-gray-400">
                Public Channel Hits
              </span>
              <span className="rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 font-mono text-[10px] text-gray-300">
                {data.results.length}{' '}
                {data.results.length === 1 ? 'message' : 'messages'}
              </span>
            </div>

            {data.results.length === 0 ? (
              <div className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-3 text-center text-[11px] text-gray-400">
                No public Telegram messages matched{' '}
                <span className="font-mono text-gray-300">
                  {data.lastCheckedQuery || data.queryInput}
                </span>
                .
              </div>
            ) : (
              <>
                <div
                  data-testid={`telegram-global-results-${id}`}
                  className="nodrag nowheel max-h-60 space-y-2 overflow-y-auto pr-0.5"
                >
                  {data.results.map((item, idx) => (
                    <div
                      key={`${item.channelName}-${item.date}-${idx}`}
                      className="space-y-1.5 rounded-md border border-gray-800 bg-gray-950 p-2.5"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <span className="truncate text-xs font-medium text-gray-100">
                          {item.channelName}
                        </span>
                        {item.messageUrl && (
                          <a
                            href={item.messageUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            aria-label={`Open message in ${item.channelName}`}
                            className="nodrag inline-flex shrink-0 items-center gap-0.5 text-[10px] text-gray-400 hover:text-gray-200"
                          >
                            <span>t.me</span>
                            <ExternalLink className="h-2.5 w-2.5" />
                          </a>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-1.5 text-[10px] text-gray-500">
                        <span className="font-mono">
                          {formatTelegramDate(item.date)}
                        </span>
                        {item.senderId && (
                          <span className="rounded border border-gray-800 bg-gray-900 px-1 py-0.5 font-mono text-[9px] text-gray-400">
                            ID: {item.senderId}
                          </span>
                        )}
                      </div>

                      <pre className="max-h-28 overflow-y-auto whitespace-pre-wrap break-words rounded border border-gray-800/80 bg-gray-900/70 p-2 font-mono text-[11px] leading-relaxed text-gray-300">
                        {item.messageText.slice(0, 600)}
                      </pre>
                    </div>
                  ))}
                </div>

                {/* Step 3: LLM Leak Context Synthesis */}
                <button
                  type="button"
                  onClick={handleAnalyzeLeaks}
                  disabled={isAnalyzing}
                  data-testid={`telegram-analyze-leaks-btn-${id}`}
                  className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {isAnalyzing ? (
                    <>
                      <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                      <span>Analyzing Leak Context...</span>
                    </>
                  ) : (
                    <>
                      <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                      <span>Analyze Leaks</span>
                    </>
                  )}
                </button>
              </>
            )}

            {aiError && (
              <div
                role="alert"
                className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-2 text-[11px] leading-relaxed text-red-400"
              >
                {aiError}
              </div>
            )}

            {data.aiAnalysis && (
              <div
                data-testid={`telegram-ai-analysis-${id}`}
                className="space-y-1.5 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between">
                  <span className="text-[10px] font-medium uppercase tracking-wide text-gray-400">
                    Leak Exposure Assessment
                  </span>
                  {data.aiModelUsed && (
                    <span className="truncate font-mono text-[10px] text-gray-500">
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
