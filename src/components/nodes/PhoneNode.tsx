import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  ExternalLink,
  Loader2,
  Phone,
  Search,
  Sparkles,
} from 'lucide-react';
import type { PhoneNodeData } from '../../types/osint';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

export function PhoneNode({ id, data, selected }: NodeProps<PhoneNodeData>) {
  const updatePhoneNodeData = useCanvasStore((s) => s.updatePhoneNodeData);
  const runPhoneIntelForNode = useCanvasStore((s) => s.runPhoneIntelForNode);
  const analyzePhoneContextForNode = useCanvasStore(
    (s) => s.analyzePhoneContextForNode,
  );
  const isAnalyzingPhone = useCanvasStore((s) =>
    Boolean(s.analyzingPhoneIds[id]),
  );
  const isAnalyzingContext = useCanvasStore((s) =>
    Boolean(s.analyzingPhoneContextIds[id]),
  );

  const [lookupError, setLookupError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const result = data.lastResult;

  const handleAnalyzePhone = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isAnalyzingPhone) return;
    setLookupError(null);
    setAiError(null);
    const res = await runPhoneIntelForNode(id);
    if (!res.ok && res.error) setLookupError(res.error);
  };

  const handleAnalyzeContext = async () => {
    if (isAnalyzingContext || !result) return;
    setAiError(null);
    const res = await analyzePhoneContextForNode(id);
    if (!res.ok && res.error) setAiError(res.error);
  };

  return (
    <div
      data-testid={`phone-node-${id}`}
      className={`w-[340px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      <Handle
        id={HANDLE_IDS.PHONE_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />
      <Handle
        id={HANDLE_IDS.PHONE_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <Phone
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updatePhoneNodeData(id, { title: e.target.value })}
          aria-label="Phone node title"
          placeholder="Phone Intel"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          TELECOM
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        {/* Phone Query Form */}
        <form onSubmit={handleAnalyzePhone} className="space-y-2">
          <div className="flex items-center gap-1.5">
            <input
              type="text"
              data-testid={`phone-country-input-${id}`}
              value={data.defaultCountry}
              onChange={(e) => {
                setLookupError(null);
                updatePhoneNodeData(id, {
                  defaultCountry: e.target.value
                    .replace(/[^a-zA-Z]/g, '')
                    .toUpperCase()
                    .slice(0, 2),
                });
              }}
              maxLength={2}
              placeholder="US"
              aria-label="Default 2-letter country code"
              title="Default 2-letter country code (e.g., US, GB)"
              className="nodrag w-12 rounded-md border border-gray-700 bg-gray-950 px-2 py-1.5 text-center font-mono text-xs uppercase text-gray-200 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
            />

            <input
              type="text"
              data-testid={`phone-input-${id}`}
              value={data.phoneInput}
              onChange={(e) => {
                setLookupError(null);
                updatePhoneNodeData(id, { phoneInput: e.target.value });
              }}
              placeholder="+1 415 555 2671"
              aria-label="Target phone number"
              className="nodrag min-w-0 flex-1 rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={isAnalyzingPhone || !data.phoneInput.trim()}
            data-testid={`phone-analyze-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isAnalyzingPhone ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Analyzing phone...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Analyze Phone</span>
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

        {/* Parsed Phone Telemetry */}
        {result && (
          <div className="space-y-2">
            {/* Format */}
            <div
              data-testid={`phone-format-${id}`}
              className="space-y-1.5 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2 text-[11px]"
            >
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-medium uppercase tracking-wide text-gray-400">
                  Format
                </span>
                <span
                  data-testid={`phone-linetype-badge-${id}`}
                  className="rounded border border-gray-700 bg-gray-800 px-1.5 py-0.5 text-[10px] leading-none text-gray-300"
                >
                  {result.lineType}
                </span>
              </div>

              <dl className="space-y-1">
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="shrink-0 text-[10px] text-gray-500">E.164</dt>
                  <dd className="truncate font-mono text-[11px] text-gray-100">
                    {result.e164}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="shrink-0 text-[10px] text-gray-500">
                    International
                  </dt>
                  <dd className="truncate font-mono text-[11px] text-gray-300">
                    {result.international}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="shrink-0 text-[10px] text-gray-500">
                    National
                  </dt>
                  <dd className="truncate font-mono text-[11px] text-gray-300">
                    {result.national}
                  </dd>
                </div>
              </dl>
            </div>

            {/* Location */}
            <div
              data-testid={`phone-location-${id}`}
              className="space-y-1 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2 text-[11px]"
            >
              <div className="text-[10px] font-medium uppercase tracking-wide text-gray-400">
                Location
              </div>
              <dl className="space-y-1">
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="shrink-0 text-[10px] text-gray-500">Country</dt>
                  <dd className="truncate text-right text-gray-200">
                    {result.country ?? '—'}
                    {result.countryCode ? ` (${result.countryCode})` : ''}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="shrink-0 text-[10px] text-gray-500">Region</dt>
                  <dd className="truncate text-right text-gray-300">
                    {result.region ?? '—'}
                  </dd>
                </div>
              </dl>
            </div>

            {/* Actionable Messenger Links */}
            <div
              data-testid={`phone-links-${id}`}
              className="space-y-1.5 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2"
            >
              <div className="text-[10px] font-medium uppercase tracking-wide text-gray-400">
                Actionable Links
              </div>
              <div className="grid grid-cols-3 gap-1.5">
                {(
                  [
                    ['WhatsApp', result.links.whatsapp],
                    ['Telegram', result.links.telegram],
                    ['Signal', result.links.signal],
                  ] as const
                ).map(([label, href]) => (
                  <a
                    key={label}
                    href={href}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="nodrag inline-flex items-center justify-center gap-1 rounded border border-gray-700 bg-gray-900 px-2 py-1 text-[10px] font-medium text-gray-300 transition-colors hover:bg-gray-800 hover:text-gray-100"
                  >
                    <span>{label}</span>
                    <ExternalLink className="h-2.5 w-2.5" aria-hidden="true" />
                  </a>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* LLM Synthesis: Telecom Context */}
        {result && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzeContext}
              disabled={isAnalyzingContext}
              data-testid={`phone-context-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzingContext ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing context...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Context</span>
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
                data-testid={`phone-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Telecom Context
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
