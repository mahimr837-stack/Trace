import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  ExternalLink,
  Loader2,
  Search,
  Sparkles,
  Wallet,
} from 'lucide-react';
import type { CryptoNodeData } from '../../types/osint';
import type { CryptoNetwork } from '../../utils/cryptoRecon';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';
import { IntelProvenanceBadge } from './IntelProvenanceBadge';

function shortenHash(hash: string): string {
  if (hash.length <= 18) return hash;
  return `${hash.slice(0, 10)}…${hash.slice(-6)}`;
}

function formatShortTimestamp(iso: string | null): string {
  if (!iso) return 'Pending';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').slice(0, 16) + 'Z';
}

export function CryptoNode({ id, data, selected }: NodeProps<CryptoNodeData>) {
  const updateCryptoNodeData = useCanvasStore((s) => s.updateCryptoNodeData);
  const runCryptoReconForNode = useCanvasStore((s) => s.runCryptoReconForNode);
  const analyzeCryptoWalletForNode = useCanvasStore(
    (s) => s.analyzeCryptoWalletForNode,
  );
  const isTracing = useCanvasStore((s) => Boolean(s.tracingCryptoIds[id]));
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingCryptoWalletIds[id]),
  );

  const [traceError, setTraceError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const result = data.lastResult;

  const handleTrace = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isTracing) return;
    setTraceError(null);
    setAiError(null);
    const res = await runCryptoReconForNode(id);
    if (!res.ok && res.error) setTraceError(res.error);
  };

  const handleAnalyze = async () => {
    if (isAnalyzing || !result) return;
    setAiError(null);
    const res = await analyzeCryptoWalletForNode(id);
    if (!res.ok && res.error) setAiError(res.error);
  };

  return (
    <div
      data-testid={`crypto-node-${id}`}
      className={`w-[340px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      <Handle
        id={HANDLE_IDS.CRYPTO_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />
      <Handle
        id={HANDLE_IDS.CRYPTO_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <Wallet
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateCryptoNodeData(id, { title: e.target.value })}
          aria-label="Crypto node title"
          placeholder="Crypto Recon"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          {data.network === 'bitcoin' ? 'BTC' : 'ETH'}
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        {/* Wallet Query Form */}
        <form onSubmit={handleTrace} className="space-y-2">
          <div className="flex items-center gap-1.5">
            <select
              aria-label="Blockchain network"
              data-testid={`crypto-network-select-${id}`}
              value={data.network}
              onChange={(e) => {
                setTraceError(null);
                updateCryptoNodeData(id, {
                  network: e.target.value as CryptoNetwork,
                });
              }}
              className="nodrag rounded-md border border-gray-700 bg-gray-950 px-2 py-1.5 text-[11px] font-medium text-gray-200 focus:border-gray-500 focus:outline-none"
            >
              <option value="bitcoin">Bitcoin</option>
              <option value="ethereum">Ethereum</option>
            </select>

            <input
              type="text"
              data-testid={`crypto-address-input-${id}`}
              value={data.address}
              onChange={(e) => {
                setTraceError(null);
                updateCryptoNodeData(id, { address: e.target.value });
              }}
              placeholder={
                data.network === 'bitcoin'
                  ? 'bc1... or 1... / 3...'
                  : '0x...'
              }
              aria-label="Wallet address"
              className="nodrag min-w-0 flex-1 rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={isTracing || !data.address.trim()}
            data-testid={`crypto-trace-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isTracing ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Tracing wallet...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Trace Wallet</span>
              </>
            )}
          </button>
        </form>

        <IntelProvenanceBadge metadata={data.metadata} />

        {traceError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {traceError}
          </div>
        )}

        {/* Metrics & Explorer */}
        {result && (
          <div className="space-y-2.5">
            <div className="flex items-center justify-between text-[11px] text-gray-400">
              <span className="truncate font-mono text-[10px] text-gray-300" title={result.address}>
                {shortenHash(result.address)}
              </span>
              <a
                href={result.explorerUrl}
                target="_blank"
                rel="noopener noreferrer"
                data-testid={`crypto-explorer-link-${id}`}
                className="inline-flex shrink-0 items-center gap-1 text-[11px] text-gray-300 underline-offset-2 transition-colors hover:text-gray-100 hover:underline"
              >
                <span>
                  {result.network === 'bitcoin' ? 'mempool.space' : 'etherscan.io'}
                </span>
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </a>
            </div>

            <div
              data-testid={`crypto-metrics-${id}`}
              className="grid grid-cols-2 gap-1.5"
            >
              <div className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-1.5">
                <div className="text-[10px] uppercase tracking-wide text-gray-500">
                  Balance
                </div>
                <div className="truncate font-mono text-xs font-medium tabular-nums text-gray-100" title={`${result.balance} ${result.unit}`}>
                  {result.balance} {result.unit}
                </div>
              </div>

              <div className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-1.5">
                <div className="text-[10px] uppercase tracking-wide text-gray-500">
                  {result.network === 'ethereum' ? 'Tx Count (Nonce)' : 'Tx Count'}
                </div>
                <div className="font-mono text-xs font-medium tabular-nums text-gray-100">
                  {result.txCount.toLocaleString()}
                </div>
              </div>

              <div className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-1.5">
                <div className="text-[10px] uppercase tracking-wide text-gray-500">
                  Total Received
                </div>
                <div className="truncate font-mono text-[11px] tabular-nums text-gray-300">
                  {result.totalReceived !== null
                    ? `${result.totalReceived} ${result.unit}`
                    : 'N/A (RPC)'}
                </div>
              </div>

              <div className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-1.5">
                <div className="text-[10px] uppercase tracking-wide text-gray-500">
                  Total Sent
                </div>
                <div className="truncate font-mono text-[11px] tabular-nums text-gray-300">
                  {result.totalSent !== null
                    ? `${result.totalSent} ${result.unit}`
                    : 'N/A (RPC)'}
                </div>
              </div>
            </div>

            {/* Recent Transactions */}
            <div className="space-y-1">
              <div className="flex items-center justify-between text-[10px] uppercase tracking-wide text-gray-400">
                <span>Recent Transactions</span>
                <span className="tabular-nums text-gray-500">
                  {result.recentTxs.length}
                </span>
              </div>

              {result.recentTxs.length > 0 ? (
                <ul
                  data-testid={`crypto-txs-list-${id}`}
                  className="nodrag nowheel max-h-40 divide-y divide-gray-800 overflow-y-auto rounded-md border border-gray-800 bg-gray-950"
                >
                  {result.recentTxs.map((tx) => (
                    <li
                      key={tx.hash}
                      className="flex items-center justify-between gap-2 px-2.5 py-1.5 text-[10px]"
                    >
                      <a
                        href={tx.explorerUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        title={tx.hash}
                        className="inline-flex min-w-0 items-center gap-1 font-mono text-gray-300 underline-offset-2 transition-colors hover:text-gray-100 hover:underline"
                      >
                        <span className="truncate">{shortenHash(tx.hash)}</span>
                        <ExternalLink className="h-2.5 w-2.5 shrink-0 text-gray-500" />
                      </a>
                      <span className="shrink-0 font-mono tabular-nums text-gray-500">
                        {formatShortTimestamp(tx.timestamp)}
                      </span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-1.5 text-[11px] text-gray-500">
                  No recent transactions available.
                </p>
              )}
            </div>
          </div>
        )}

        {/* LLM Synthesis: Wallet Profiling */}
        {result && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyze}
              disabled={isAnalyzing}
              data-testid={`crypto-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing wallet...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Wallet</span>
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
                data-testid={`crypto-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Wallet Profile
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
