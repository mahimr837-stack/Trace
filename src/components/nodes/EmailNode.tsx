import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  CheckCircle2,
  Loader2,
  Mail,
  Search,
  Sparkles,
  XCircle,
} from 'lucide-react';
import type { EmailNodeData } from '../../types/osint';
import type { EmailIntelMode } from '../../utils/emailIntel';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

function formatHopTime(iso: string | null, raw: string | null): string {
  if (iso) {
    return `${iso.slice(0, 10)} ${iso.slice(11, 19)}Z`;
  }
  return raw || 'Unknown time';
}

export function EmailNode({ id, data, selected }: NodeProps<EmailNodeData>) {
  const updateEmailNodeData = useCanvasStore((s) => s.updateEmailNodeData);
  const runEmailIntelForNode = useCanvasStore((s) => s.runEmailIntelForNode);
  const analyzeEmailContextForNode = useCanvasStore(
    (s) => s.analyzeEmailContextForNode,
  );
  const isFetching = useCanvasStore((s) => Boolean(s.analyzingEmailIds[id]));
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingEmailContextIds[id]),
  );

  const [lookupError, setLookupError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const result = data.lastResult;
  const domainIntel = result?.domainIntel ?? null;
  const headersIntel = result?.headersIntel ?? null;

  const canSubmit =
    data.mode === 'email'
      ? Boolean(data.emailInput.trim())
      : Boolean(data.headersInput.trim());

  const handleModeChange = (mode: EmailIntelMode) => {
    setLookupError(null);
    updateEmailNodeData(id, { mode });
  };

  const handleAnalyzeEmail = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isFetching || !canSubmit) return;
    setLookupError(null);
    setAiError(null);
    const res = await runEmailIntelForNode(id);
    if (!res.ok && res.error) setLookupError(res.error);
  };

  const handleAnalyzeContext = async () => {
    if (isAnalyzing || !result) return;
    setAiError(null);
    const res = await analyzeEmailContextForNode(id);
    if (!res.ok && res.error) setAiError(res.error);
  };

  return (
    <div
      data-testid={`email-node-${id}`}
      className={`w-[340px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      <Handle
        id={HANDLE_IDS.EMAIL_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />
      <Handle
        id={HANDLE_IDS.EMAIL_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <Mail
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateEmailNodeData(id, { title: e.target.value })}
          aria-label="Email Intel node title"
          placeholder="Email Intel"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          EMAIL
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        {/* Mode Switcher */}
        <div
          role="tablist"
          aria-label="Email intelligence mode"
          className="grid grid-cols-2 gap-1 rounded-md border border-gray-800 bg-gray-950 p-0.5"
        >
          <button
            type="button"
            role="tab"
            aria-selected={data.mode === 'email'}
            data-testid={`email-mode-address-${id}`}
            onClick={() => handleModeChange('email')}
            className={`nodrag rounded px-2 py-1 text-[11px] font-medium transition-colors ${
              data.mode === 'email'
                ? 'bg-gray-800 text-gray-100'
                : 'text-gray-400 hover:text-gray-200'
            }`}
          >
            Email Address
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={data.mode === 'headers'}
            data-testid={`email-mode-headers-${id}`}
            onClick={() => handleModeChange('headers')}
            className={`nodrag rounded px-2 py-1 text-[11px] font-medium transition-colors ${
              data.mode === 'headers'
                ? 'bg-gray-800 text-gray-100'
                : 'text-gray-400 hover:text-gray-200'
            }`}
          >
            Raw Headers
          </button>
        </div>

        {/* Input Form */}
        <form onSubmit={handleAnalyzeEmail} className="space-y-2">
          {data.mode === 'email' ? (
            <input
              type="text"
              data-testid={`email-address-input-${id}`}
              value={data.emailInput}
              onChange={(e) => {
                setLookupError(null);
                updateEmailNodeData(id, { emailInput: e.target.value });
              }}
              placeholder="target@example.com"
              aria-label="Email address"
              spellCheck={false}
              className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
            />
          ) : (
            <textarea
              rows={5}
              data-testid={`email-headers-input-${id}`}
              value={data.headersInput}
              onChange={(e) => {
                setLookupError(null);
                updateEmailNodeData(id, { headersInput: e.target.value });
              }}
              placeholder="Paste raw email headers (Received, From, To, Return-Path, X-Originating-IP)..."
              aria-label="Raw email headers"
              spellCheck={false}
              className="nodrag nowheel w-full resize-y rounded-md border border-gray-700 bg-gray-950 p-2 font-mono text-[10px] leading-relaxed text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
            />
          )}

          <button
            type="submit"
            disabled={isFetching || !canSubmit}
            data-testid={`email-analyze-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isFetching ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Analyzing Email...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Analyze Email</span>
              </>
            )}
          </button>
        </form>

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
          <div data-testid={`email-results-${id}`} className="space-y-2.5">
            {/* Domain Info */}
            {domainIntel && (
              <div className="space-y-2 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[10px] font-medium uppercase tracking-wide text-gray-400">
                    Domain Info
                  </span>
                  <div className="flex items-center gap-1.5">
                    <span className="truncate font-mono text-[10px] text-gray-300">
                      {domainIntel.domain}
                    </span>
                    {domainIntel.isDisposable && (
                      <span
                        data-testid={`email-disposable-badge-${id}`}
                        className="rounded border border-red-800 bg-red-950/60 px-1.5 py-0.5 font-mono text-[9px] font-medium uppercase text-red-400"
                      >
                        Disposable
                      </span>
                    )}
                  </div>
                </div>

                {/* SPF & DMARC Status */}
                <div className="grid grid-cols-2 gap-1.5">
                  <div
                    className="rounded border border-gray-800 bg-gray-900 px-2 py-1"
                    title={domainIntel.spf.record ?? 'No SPF TXT record found'}
                  >
                    <div className="text-[9px] uppercase tracking-wide text-gray-500">
                      SPF
                    </div>
                    <div
                      className={`mt-0.5 inline-flex items-center gap-1 font-mono text-[10px] font-medium ${
                        domainIntel.spf.present
                          ? 'text-emerald-400'
                          : 'text-red-400'
                      }`}
                    >
                      {domainIntel.spf.present ? (
                        <>
                          <CheckCircle2 className="h-3 w-3 shrink-0" />
                          <span>
                            Secure
                            {domainIntel.spf.policy !== 'unknown'
                              ? ` (${domainIntel.spf.policy})`
                              : ''}
                          </span>
                        </>
                      ) : (
                        <>
                          <XCircle className="h-3 w-3 shrink-0" />
                          <span>Missing</span>
                        </>
                      )}
                    </div>
                  </div>

                  <div
                    className="rounded border border-gray-800 bg-gray-900 px-2 py-1"
                    title={
                      domainIntel.dmarc.record ?? 'No _dmarc TXT record found'
                    }
                  >
                    <div className="text-[9px] uppercase tracking-wide text-gray-500">
                      DMARC
                    </div>
                    <div
                      className={`mt-0.5 inline-flex items-center gap-1 font-mono text-[10px] font-medium ${
                        domainIntel.dmarc.present
                          ? 'text-emerald-400'
                          : 'text-red-400'
                      }`}
                    >
                      {domainIntel.dmarc.present ? (
                        <>
                          <CheckCircle2 className="h-3 w-3 shrink-0" />
                          <span>
                            {domainIntel.dmarc.policy
                              ? `p=${domainIntel.dmarc.policy}`
                              : 'Configured'}
                          </span>
                        </>
                      ) : (
                        <>
                          <XCircle className="h-3 w-3 shrink-0" />
                          <span>Missing</span>
                        </>
                      )}
                    </div>
                  </div>
                </div>

                {/* MX Servers */}
                <div className="space-y-1">
                  <div className="flex items-center justify-between text-[9px] uppercase tracking-wide text-gray-500">
                    <span>MX Servers</span>
                    <span className="font-mono tabular-nums">
                      {domainIntel.mx.length}
                    </span>
                  </div>
                  {domainIntel.mx.length > 0 ? (
                    <ul className="nodrag nowheel max-h-24 space-y-0.5 overflow-y-auto font-mono text-[10px] text-gray-300">
                      {domainIntel.mx.map((m, idx) => (
                        <li
                          key={`${m.exchange}-${idx}`}
                          className="flex items-center justify-between gap-2 rounded bg-gray-900 px-1.5 py-0.5"
                        >
                          <span className="truncate">{m.exchange}</span>
                          <span className="shrink-0 tabular-nums text-gray-500">
                            {m.priority}
                          </span>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="font-mono text-[10px] text-gray-600">
                      No MX records found
                    </p>
                  )}
                </div>
              </div>
            )}

            {/* Header Routing */}
            {headersIntel && (
              <div className="space-y-2 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2">
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide">
                    Header Routing
                  </span>
                  <span className="font-mono tabular-nums text-gray-500">
                    {headersIntel.hops.length}{' '}
                    {headersIntel.hops.length === 1 ? 'hop' : 'hops'}
                  </span>
                </div>

                <dl className="grid grid-cols-[76px_1fr] gap-x-2 gap-y-0.5 text-[10px]">
                  {headersIntel.from && (
                    <>
                      <dt className="text-gray-500">From</dt>
                      <dd
                        className="truncate font-mono text-gray-200"
                        title={headersIntel.from}
                      >
                        {headersIntel.from}
                      </dd>
                    </>
                  )}
                  {headersIntel.to && (
                    <>
                      <dt className="text-gray-500">To</dt>
                      <dd
                        className="truncate font-mono text-gray-200"
                        title={headersIntel.to}
                      >
                        {headersIntel.to}
                      </dd>
                    </>
                  )}
                  {headersIntel.returnPath && (
                    <>
                      <dt className="text-gray-500">Return-Path</dt>
                      <dd
                        className="truncate font-mono text-gray-200"
                        title={headersIntel.returnPath}
                      >
                        {headersIntel.returnPath}
                      </dd>
                    </>
                  )}
                  {headersIntel.xOriginatingIp && (
                    <>
                      <dt className="text-gray-500">Origin IP</dt>
                      <dd className="truncate font-mono text-gray-100">
                        {headersIntel.xOriginatingIp}
                      </dd>
                    </>
                  )}
                </dl>

                {headersIntel.hops.length > 0 ? (
                  <ol
                    data-testid={`email-hops-list-${id}`}
                    className="nodrag nowheel max-h-44 divide-y divide-gray-800 overflow-y-auto border-t border-gray-800 pt-1"
                  >
                    {headersIntel.hops.map((hop) => (
                      <li
                        key={`hop-${hop.hopNumber}`}
                        className="space-y-0.5 py-1.5 first:pt-0.5 last:pb-0"
                      >
                        <div className="flex items-center justify-between gap-2 text-[10px]">
                          <span className="font-mono font-medium text-gray-200">
                            #{hop.hopNumber}{' '}
                            {hop.ip ? hop.ip : hop.fromHost || 'Internal hop'}
                          </span>
                          <span className="truncate font-mono text-[9px] text-gray-500">
                            {formatHopTime(hop.timestampIso, hop.timestamp)}
                          </span>
                        </div>
                        {(hop.fromHost || hop.byHost) && (
                          <div className="truncate font-mono text-[9px] text-gray-400">
                            {hop.fromHost ? `from ${hop.fromHost}` : ''}
                            {hop.fromHost && hop.byHost ? ' → ' : ''}
                            {hop.byHost ? `by ${hop.byHost}` : ''}
                          </div>
                        )}
                      </li>
                    ))}
                  </ol>
                ) : (
                  <p className="border-t border-gray-800 pt-1.5 font-mono text-[10px] text-gray-600">
                    No Received routing hops found
                  </p>
                )}
              </div>
            )}
          </div>
        )}

        {/* LLM Synthesis: Email Context Analysis */}
        {result && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzeContext}
              disabled={isAnalyzing}
              data-testid={`email-analyze-context-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing context...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Email Context</span>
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
                data-testid={`email-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Email Context Analysis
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
