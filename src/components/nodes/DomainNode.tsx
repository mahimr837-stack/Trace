import { useMemo, useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Loader2,
  Network,
  Search,
  Sparkles,
} from 'lucide-react';
import type { DomainNodeData } from '../../types/osint';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';
import { IntelProvenanceBadge } from './IntelProvenanceBadge';

export function DomainNode({ id, data, selected }: NodeProps<DomainNodeData>) {
  const updateDomainNodeData = useCanvasStore(
    (state) => state.updateDomainNodeData,
  );
  const runDomainReconForNode = useCanvasStore(
    (state) => state.runDomainReconForNode,
  );
  const analyzeDomainInfrastructureForNode = useCanvasStore(
    (state) => state.analyzeDomainInfrastructureForNode,
  );
  const isRunningRecon = useCanvasStore((state) =>
    Boolean(state.runningDomainReconIds[id]),
  );
  const isAnalyzing = useCanvasStore((state) =>
    Boolean(state.analyzingDomainInfraIds[id]),
  );

  const [dnsOpen, setDnsOpen] = useState(true);
  const [subdomainsOpen, setSubdomainsOpen] = useState(true);
  const [reconError, setReconError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const hasReconData = Boolean(data.dns) || data.subdomains.length > 0;

  const totalDnsCount = useMemo(() => {
    if (!data.dns) return 0;
    return (
      data.dns.A.length +
      data.dns.AAAA.length +
      data.dns.MX.length +
      data.dns.TXT.length +
      data.dns.NS.length
    );
  }, [data.dns]);

  const handleRunRecon = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isRunningRecon) return;
    setReconError(null);
    setAiError(null);
    const res = await runDomainReconForNode(id);
    if (!res.ok && res.error) {
      setReconError(res.error);
    }
  };

  const handleAnalyzeInfrastructure = async () => {
    if (isAnalyzing || !hasReconData) return;
    setAiError(null);
    const res = await analyzeDomainInfrastructureForNode(id);
    if (!res.ok && res.error) {
      setAiError(res.error);
    }
  };

  return (
    <div
      data-testid={`domain-node-${id}`}
      className={`w-[340px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Target Handle */}
      <Handle
        id={HANDLE_IDS.DOMAIN_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Source Handle */}
      <Handle
        id={HANDLE_IDS.DOMAIN_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <Network
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateDomainNodeData(id, { title: e.target.value })}
          aria-label="Domain node title"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
          placeholder="Domain Recon"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          INFRA
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        {/* Domain Query Form */}
        <form onSubmit={handleRunRecon} className="space-y-2">
          <input
            type="text"
            data-testid={`domain-input-${id}`}
            value={data.domainInput}
            onChange={(e) => {
              setReconError(null);
              updateDomainNodeData(id, { domainInput: e.target.value });
            }}
            placeholder="example.com"
            aria-label="Target domain name"
            className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
          />

          <button
            type="submit"
            disabled={isRunningRecon || !data.domainInput.trim()}
            data-testid={`domain-run-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isRunningRecon ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Running recon...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Run Recon</span>
              </>
            )}
          </button>
        </form>

        <IntelProvenanceBadge metadata={data.metadata} />

        {reconError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {reconError}
          </div>
        )}

        {data.warnings && data.warnings.length > 0 && (
          <div className="space-y-1 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-1.5 text-[11px] text-gray-400">
            {data.warnings.map((warning, idx) => (
              <p key={idx}>{warning}</p>
            ))}
          </div>
        )}

        {/* Collapsible Recon Sections */}
        {hasReconData && (
          <div className="space-y-2">
            {/* DNS Records Collapsible Section */}
            <div className="overflow-hidden rounded-md border border-gray-800 bg-gray-950">
              <button
                type="button"
                onClick={() => setDnsOpen((prev) => !prev)}
                data-testid={`domain-dns-toggle-${id}`}
                aria-expanded={dnsOpen}
                className="nodrag flex w-full items-center justify-between px-2.5 py-1.5 text-left text-[11px] font-medium text-gray-200 transition-colors hover:bg-gray-900"
              >
                <span className="inline-flex items-center gap-1.5">
                  {dnsOpen ? (
                    <ChevronDown className="h-3.5 w-3.5 text-gray-400" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5 text-gray-400" />
                  )}
                  <span>DNS Records</span>
                </span>
                <span className="tabular-nums text-[10px] text-gray-400">
                  {totalDnsCount}
                </span>
              </button>

              {dnsOpen && data.dns && (
                <div
                  data-testid={`domain-dns-panel-${id}`}
                  className="nodrag nowheel max-h-52 space-y-2 overflow-y-auto border-t border-gray-800 px-2.5 py-2 text-[11px]"
                >
                  {(
                    [
                      ['A', data.dns.A],
                      ['AAAA', data.dns.AAAA],
                      ['NS', data.dns.NS],
                      [
                        'MX',
                        data.dns.MX.map((m) => `${m.priority} ${m.exchange}`),
                      ],
                      ['TXT', data.dns.TXT],
                    ] as const
                  ).map(([label, values]) => (
                    <div key={label} className="space-y-0.5">
                      <div className="flex items-center justify-between text-[10px] font-medium uppercase tracking-wide text-gray-400">
                        <span>{label}</span>
                        <span className="tabular-nums text-gray-500">
                          {values.length}
                        </span>
                      </div>
                      {values.length > 0 ? (
                        <ul className="space-y-0.5 font-mono text-[10px] text-gray-200">
                          {values.map((val, idx) => (
                            <li
                              key={`${label}-${idx}`}
                              className="break-all rounded bg-gray-900 px-1.5 py-0.5 text-gray-300"
                            >
                              {val}
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p className="font-mono text-[10px] text-gray-600">
                          None
                        </p>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Subdomains Collapsible Section */}
            <div className="overflow-hidden rounded-md border border-gray-800 bg-gray-950">
              <button
                type="button"
                onClick={() => setSubdomainsOpen((prev) => !prev)}
                data-testid={`domain-subdomains-toggle-${id}`}
                aria-expanded={subdomainsOpen}
                className="nodrag flex w-full items-center justify-between px-2.5 py-1.5 text-left text-[11px] font-medium text-gray-200 transition-colors hover:bg-gray-900"
              >
                <span className="inline-flex items-center gap-1.5">
                  {subdomainsOpen ? (
                    <ChevronDown className="h-3.5 w-3.5 text-gray-400" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5 text-gray-400" />
                  )}
                  <span>Subdomains</span>
                </span>
                <span className="tabular-nums text-[10px] text-gray-400">
                  {data.subdomains.length}
                </span>
              </button>

              {subdomainsOpen && (
                <div
                  data-testid={`domain-subdomains-panel-${id}`}
                  className="nodrag nowheel max-h-48 overflow-y-auto border-t border-gray-800"
                >
                  {data.subdomains.length > 0 ? (
                    <ul className="divide-y divide-gray-800">
                      {data.subdomains.map((sub) => (
                        <li
                          key={sub}
                          className="flex items-center justify-between gap-2 px-2.5 py-1 font-mono text-[10px] text-gray-300"
                        >
                          <span className="min-w-0 flex-1 truncate" title={sub}>
                            {sub}
                          </span>
                          <a
                            href={`https://${sub}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            aria-label={`Open ${sub}`}
                            className="shrink-0 text-gray-500 transition-colors hover:text-gray-200"
                          >
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="px-2.5 py-2 text-[11px] text-gray-500">
                      No subdomains discovered in Certificate Transparency logs.
                    </p>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        {/* LLM Synthesis: Infrastructure Analysis */}
        {hasReconData && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzeInfrastructure}
              disabled={isAnalyzing}
              data-testid={`domain-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing infrastructure...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Infrastructure</span>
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
                data-testid={`domain-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Infrastructure Analysis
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
