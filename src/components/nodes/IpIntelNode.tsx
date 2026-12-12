import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  ExternalLink,
  Loader2,
  MapPin,
  Search,
  Sparkles,
} from 'lucide-react';
import type { IpIntelNodeData } from '../../types/osint';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';
import { IntelProvenanceBadge } from './IntelProvenanceBadge';

function formatRegDate(iso: string | null): string {
  if (!iso) return 'Unknown';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().slice(0, 10);
}

export function IpIntelNode({ id, data, selected }: NodeProps<IpIntelNodeData>) {
  const updateIpIntelNodeData = useCanvasStore((s) => s.updateIpIntelNodeData);
  const runIpIntelForNode = useCanvasStore((s) => s.runIpIntelForNode);
  const analyzeIpContextForNode = useCanvasStore(
    (s) => s.analyzeIpContextForNode,
  );
  const isAnalyzingIp = useCanvasStore((s) => Boolean(s.analyzingIpIds[id]));
  const isAnalyzingContext = useCanvasStore((s) =>
    Boolean(s.analyzingIpContextIds[id]),
  );

  const [lookupError, setLookupError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const result = data.lastResult;

  const activeFlags = result
    ? ([
        result.network.hosting ? 'Hosting' : null,
        result.network.proxy ? 'Proxy' : null,
        result.network.mobile ? 'Mobile' : null,
      ].filter(Boolean) as string[])
    : [];

  const handleAnalyzeIp = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isAnalyzingIp) return;
    setLookupError(null);
    setAiError(null);
    const res = await runIpIntelForNode(id);
    if (!res.ok && res.error) setLookupError(res.error);
  };

  const handleAnalyzeContext = async () => {
    if (isAnalyzingContext || !result) return;
    setAiError(null);
    const res = await analyzeIpContextForNode(id);
    if (!res.ok && res.error) setAiError(res.error);
  };

  return (
    <div
      data-testid={`ip-intel-node-${id}`}
      className={`w-[340px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      <Handle
        id={HANDLE_IDS.IP_INTEL_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />
      <Handle
        id={HANDLE_IDS.IP_INTEL_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <MapPin
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateIpIntelNodeData(id, { title: e.target.value })}
          aria-label="IP Intel node title"
          placeholder="IP Intel"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          {result ? `IPv${result.version}` : 'IP'}
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        {/* IP Query Form */}
        <form onSubmit={handleAnalyzeIp} className="space-y-2">
          <input
            type="text"
            data-testid={`ip-intel-input-${id}`}
            value={data.ipInput}
            onChange={(e) => {
              setLookupError(null);
              updateIpIntelNodeData(id, { ipInput: e.target.value });
            }}
            placeholder="8.8.8.8 or 2001:4860:4860::8888"
            aria-label="Target IP address"
            className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
          />

          <button
            type="submit"
            disabled={isAnalyzingIp || !data.ipInput.trim()}
            data-testid={`ip-intel-run-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isAnalyzingIp ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Analyzing IP...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Analyze IP</span>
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

        {result && result.warnings.length > 0 && (
          <div className="space-y-1 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-1.5 text-[11px] text-gray-400">
            {result.warnings.map((warning, idx) => (
              <p key={idx}>{warning}</p>
            ))}
          </div>
        )}

        {/* Structured IP Intel Sections */}
        {result && (
          <div className="space-y-2">
            {/* Geolocation */}
            <div
              data-testid={`ip-intel-geo-${id}`}
              className="space-y-1.5 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2"
            >
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-medium uppercase tracking-wide text-gray-400">
                  Geolocation
                </span>
                {result.geolocation.mapsUrl && (
                  <a
                    href={result.geolocation.mapsUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    data-testid={`ip-intel-maps-link-${id}`}
                    className="inline-flex items-center gap-1 text-[10px] text-gray-300 underline-offset-2 transition-colors hover:text-gray-100 hover:underline"
                  >
                    <span>Google Maps</span>
                    <ExternalLink className="h-2.5 w-2.5" aria-hidden="true" />
                  </a>
                )}
              </div>

              <div className="grid grid-cols-3 gap-1.5 text-[11px]">
                <div>
                  <div className="text-[10px] text-gray-500">Country</div>
                  <div className="truncate text-gray-200" title={result.geolocation.country ?? ''}>
                    {result.geolocation.country ?? '—'}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] text-gray-500">Region</div>
                  <div className="truncate text-gray-200" title={result.geolocation.region ?? ''}>
                    {result.geolocation.region ?? '—'}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] text-gray-500">City</div>
                  <div className="truncate text-gray-200" title={result.geolocation.city ?? ''}>
                    {result.geolocation.city ?? '—'}
                  </div>
                </div>
              </div>
            </div>

            {/* Network */}
            <div
              data-testid={`ip-intel-network-${id}`}
              className="space-y-1.5 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2 text-[11px]"
            >
              <div className="text-[10px] font-medium uppercase tracking-wide text-gray-400">
                Network
              </div>

              <dl className="space-y-1">
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="shrink-0 text-[10px] text-gray-500">ISP</dt>
                  <dd className="truncate text-right text-gray-200" title={result.network.isp ?? ''}>
                    {result.network.isp ?? '—'}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="shrink-0 text-[10px] text-gray-500">Org</dt>
                  <dd className="truncate text-right text-gray-200" title={result.network.org ?? ''}>
                    {result.network.org ?? '—'}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="shrink-0 text-[10px] text-gray-500">ASN</dt>
                  <dd className="truncate text-right font-mono text-[10px] text-gray-300" title={result.network.asn ?? ''}>
                    {result.network.asn ?? '—'}
                  </dd>
                </div>
              </dl>

              <div className="flex flex-wrap gap-1 pt-0.5">
                {activeFlags.length > 0 ? (
                  activeFlags.map((flag) => (
                    <span
                      key={flag}
                      className="rounded border border-gray-700 bg-gray-800 px-1.5 py-0.5 text-[10px] leading-none text-gray-300"
                    >
                      {flag}
                    </span>
                  ))
                ) : (
                  <span className="text-[10px] text-gray-500">
                    No Hosting / Proxy / Mobile flags
                  </span>
                )}
              </div>
            </div>

            {/* Registration (RDAP) */}
            <div
              data-testid={`ip-intel-registration-${id}`}
              className="space-y-1.5 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2 text-[11px]"
            >
              <div className="text-[10px] font-medium uppercase tracking-wide text-gray-400">
                Registration (RDAP)
              </div>

              <dl className="space-y-1">
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="shrink-0 text-[10px] text-gray-500">Network</dt>
                  <dd className="truncate text-right font-mono text-[10px] text-gray-200" title={result.registration.networkName ?? ''}>
                    {result.registration.networkName ?? '—'}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="shrink-0 text-[10px] text-gray-500">CIDR</dt>
                  <dd className="truncate text-right font-mono text-[10px] text-gray-300" title={result.registration.cidr ?? ''}>
                    {result.registration.cidr ?? '—'}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="shrink-0 text-[10px] text-gray-500">Registered</dt>
                  <dd className="shrink-0 font-mono text-[10px] tabular-nums text-gray-300">
                    {formatRegDate(result.registration.registrationDate)}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="shrink-0 text-[10px] text-gray-500">Abuse</dt>
                  <dd className="truncate text-right font-mono text-[10px] text-gray-300" title={result.registration.abuseContact ?? ''}>
                    {result.registration.abuseContact ?? '—'}
                  </dd>
                </div>
              </dl>
            </div>
          </div>
        )}

        {/* LLM Synthesis: IP Infrastructure Context */}
        {result && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzeContext}
              disabled={isAnalyzingContext}
              data-testid={`ip-intel-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzingContext ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing IP context...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze IP Context</span>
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
                data-testid={`ip-intel-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    IP Context Analysis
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
